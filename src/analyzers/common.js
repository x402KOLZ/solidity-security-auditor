'use strict';

const {
  visit,
  extractFunctions,
  extractPragmas,
  extractContracts,
  collectNodes,
  extractStateVars,
} = require('../parser');

const ANALYZER_ID = 'COMMON';

/**
 * Check for unchecked ERC20 transfer/transferFrom return values.
 * These can silently fail if not using SafeERC20.
 */
function checkUncheckedTransfers(ast) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    if (!fn.body) continue;
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    // Collect all expression statements (meaning the return value is discarded)
    visit(fn.body, {
      ExpressionStatement(stmtNode) {
        if (!stmtNode.expression || stmtNode.expression.type !== 'FunctionCall') return;
        const call = stmtNode.expression;
        const expr = call.expression;

        if (expr && expr.type === 'MemberAccess') {
          const name = expr.memberName;
          if (['transfer', 'transferFrom', 'approve'].includes(name)) {
            // Check if this is on a token contract (not address.transfer which is ETH)
            // address.transfer() takes 1 arg; ERC20 transfer takes 2
            const argCount = call.arguments ? call.arguments.length : 0;
            if (name === 'transfer' && argCount === 2) {
              // Likely ERC20 transfer(to, amount) — return value unchecked
              findings.push({
                id: `${ANALYZER_ID}-001`,
                title: 'Unchecked ERC20 transfer() Return Value',
                severity: 'high',
                description:
                  `In ${contractName}.${fnName}(): ERC20 ${name}() return value is not checked ` +
                  `at line ${stmtNode.loc ? stmtNode.loc.start.line : '?'}. Some tokens (e.g., USDT) ` +
                  `return false instead of reverting on failure.`,
                line: stmtNode.loc ? stmtNode.loc.start.line : null,
                recommendation:
                  'Use OpenZeppelin\'s SafeERC20 library and call safeTransfer() / safeTransferFrom() / safeApprove() instead.',
              });
            } else if (name === 'transferFrom' && argCount === 3) {
              findings.push({
                id: `${ANALYZER_ID}-001`,
                title: 'Unchecked ERC20 transferFrom() Return Value',
                severity: 'high',
                description:
                  `In ${contractName}.${fnName}(): ERC20 ${name}() return value is not checked ` +
                  `at line ${stmtNode.loc ? stmtNode.loc.start.line : '?'}. Some tokens return false on failure.`,
                line: stmtNode.loc ? stmtNode.loc.start.line : null,
                recommendation:
                  'Use OpenZeppelin\'s SafeERC20 library with safeTransferFrom().',
              });
            } else if (name === 'approve') {
              findings.push({
                id: `${ANALYZER_ID}-001`,
                title: 'Unchecked ERC20 approve() Return Value',
                severity: 'medium',
                description:
                  `In ${contractName}.${fnName}(): ERC20 ${name}() return value is not checked ` +
                  `at line ${stmtNode.loc ? stmtNode.loc.start.line : '?'}.`,
                line: stmtNode.loc ? stmtNode.loc.start.line : null,
                recommendation:
                  'Use OpenZeppelin\'s SafeERC20 library with safeApprove() or forceApprove().',
              });
            }
          }
        }
      },
    });
  }

  return findings;
}

/**
 * Check for tx.origin usage for authentication.
 */
function checkTxOrigin(ast) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    if (!fn.body) continue;
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    visit(fn.body, {
      MemberAccess(node) {
        if (
          node.memberName === 'origin' &&
          node.expression &&
          node.expression.type === 'Identifier' &&
          node.expression.name === 'tx'
        ) {
          findings.push({
            id: `${ANALYZER_ID}-002`,
            title: 'tx.origin Used for Authentication',
            severity: 'high',
            description:
              `In ${contractName}.${fnName}(): tx.origin is used at line ` +
              `${node.loc ? node.loc.start.line : '?'}. tx.origin returns the original ` +
              `external account that started the transaction, which can be exploited via phishing attacks ` +
              `where a malicious contract forwards the call.`,
            line: node.loc ? node.loc.start.line : null,
            recommendation:
              'Use msg.sender instead of tx.origin for authentication. tx.origin should almost never be used for authorization.',
          });
        }
      },
    });
  }

  return findings;
}

/**
 * Check for floating pragma (unlocked compiler version).
 */
function checkFloatingPragma(ast) {
  const findings = [];
  const pragmas = extractPragmas(ast);

  for (const pragma of pragmas) {
    if (pragma.name === 'solidity' && pragma.value) {
      const value = pragma.value;
      // Floating: ^0.8.0, >=0.8.0, >0.8.0, >=0.8.0 <0.9.0
      if (value.includes('^') || value.includes('>') || value.includes('<')) {
        findings.push({
          id: `${ANALYZER_ID}-003`,
          title: 'Floating Pragma',
          severity: 'low',
          description:
            `Pragma directive "pragma solidity ${value}" allows a range of compiler versions. ` +
            `Different compiler versions may produce different bytecode, and newer versions ` +
            `may introduce breaking changes or bugs.`,
          line: pragma.loc ? pragma.loc.start.line : null,
          recommendation:
            'Lock the Solidity version to a specific release (e.g., pragma solidity 0.8.19;) ' +
            'for production deployments to ensure consistent compilation.',
        });
      }
    }
  }

  return findings;
}

/**
 * Check for integer overflow potential in pre-0.8.0 contracts without SafeMath.
 */
function checkIntegerOverflow(ast, source) {
  const findings = [];
  const pragmas = extractPragmas(ast);

  let solidityVersion = null;
  for (const pragma of pragmas) {
    if (pragma.name === 'solidity' && pragma.value) {
      solidityVersion = pragma.value;
      break;
    }
  }

  if (!solidityVersion) return findings;

  // Check if version is < 0.8.0
  const versionMatch = solidityVersion.match(/(\d+)\.(\d+)\.(\d+)/);
  if (!versionMatch) return findings;

  const major = parseInt(versionMatch[1], 10);
  const minor = parseInt(versionMatch[2], 10);

  if (major === 0 && minor < 8) {
    // Check if SafeMath is used
    const contracts = extractContracts(ast);
    const sourceLines = source.split('\n');
    const usesSafeMath = sourceLines.some(
      (line) => line.includes('using SafeMath') || line.includes('import') && line.includes('SafeMath')
    );

    if (!usesSafeMath) {
      // Check for arithmetic operations
      const functions = extractFunctions(ast);
      for (const fn of functions) {
        if (!fn.body) continue;
        const contractName = fn._contractName || 'Unknown';
        const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

        const binaryOps = collectNodes(fn.body, 'BinaryOperation');
        for (const op of binaryOps) {
          if (['+', '-', '*', '**'].includes(op.operator)) {
            findings.push({
              id: `${ANALYZER_ID}-004`,
              title: 'Integer Overflow/Underflow Risk',
              severity: 'high',
              description:
                `In ${contractName}.${fnName}(): arithmetic operation '${op.operator}' at line ` +
                `${op.loc ? op.loc.start.line : '?'} in Solidity ${solidityVersion} without SafeMath. ` +
                `Solidity versions before 0.8.0 do not have built-in overflow checks.`,
              line: op.loc ? op.loc.start.line : null,
              recommendation:
                'Use OpenZeppelin\'s SafeMath library for all arithmetic operations, or upgrade to Solidity 0.8.0+ ' +
                'which has built-in overflow/underflow protection.',
            });
            // Only report once per function
            break;
          }
        }
      }
    }
  }

  return findings;
}

/**
 * Check for block.timestamp dependency in critical logic.
 */
function checkTimestampDependency(ast) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    if (!fn.body) continue;
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    let reported = false;
    visit(fn.body, {
      MemberAccess(node) {
        if (reported) return;
        if (
          node.memberName === 'timestamp' &&
          node.expression &&
          node.expression.type === 'Identifier' &&
          node.expression.name === 'block'
        ) {
          // Check if used in a comparison or condition (more concerning)
          findings.push({
            id: `${ANALYZER_ID}-005`,
            title: 'Block Timestamp Dependency',
            severity: 'low',
            description:
              `In ${contractName}.${fnName}(): block.timestamp is used at line ` +
              `${node.loc ? node.loc.start.line : '?'}. Miners can manipulate ` +
              `block timestamps by ~15 seconds, which may affect time-sensitive logic.`,
            line: node.loc ? node.loc.start.line : null,
            recommendation:
              'Avoid relying on block.timestamp for critical logic such as random number generation ' +
              'or strict time-based conditions. For time-dependent operations, consider using block numbers ' +
              'or Chainlink VRF for randomness.',
          });
          reported = true;
        }
      },
    });

    // Also check for `now` keyword (alias for block.timestamp in older versions)
    if (!reported) {
      visit(fn.body, {
        Identifier(node) {
          if (reported) return;
          if (node.name === 'now') {
            findings.push({
              id: `${ANALYZER_ID}-005`,
              title: 'Block Timestamp Dependency (now keyword)',
              severity: 'low',
              description:
                `In ${contractName}.${fnName}(): 'now' keyword is used at line ` +
                `${node.loc ? node.loc.start.line : '?'}. 'now' is an alias for block.timestamp ` +
                `and can be manipulated by miners.`,
              line: node.loc ? node.loc.start.line : null,
              recommendation:
                'Avoid relying on block.timestamp/now for critical logic. ' +
                'Note: "now" is deprecated in Solidity 0.7.0+.',
            });
            reported = true;
          }
        },
      });
    }
  }

  return findings;
}

/**
 * Check for uninitialized storage pointers.
 * In older Solidity, local struct variables default to storage and can overwrite state.
 */
function checkUninitializedStorage(ast) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    if (!fn.body) continue;
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    visit(fn.body, {
      StateVariableDeclarationStatement(node) {
        // This is actually a local variable that looks like a state variable
        // Check for storage keyword without initialization
      },
      VariableDeclarationStatement(node) {
        if (!node.variables) return;
        for (const v of node.variables) {
          if (v && v.storageLocation === 'storage' && !node.initialValue) {
            findings.push({
              id: `${ANALYZER_ID}-006`,
              title: 'Uninitialized Storage Pointer',
              severity: 'high',
              description:
                `In ${contractName}.${fnName}(): storage variable '${v.name || 'unknown'}' ` +
                `declared at line ${v.loc ? v.loc.start.line : '?'} is uninitialized. ` +
                `Uninitialized storage pointers default to slot 0 and can overwrite critical state variables.`,
              line: v.loc ? v.loc.start.line : null,
              recommendation:
                'Always initialize storage pointers. Use "memory" instead of "storage" if a copy is sufficient, ' +
                'or explicitly assign the storage pointer to a state variable.',
            });
          }
        }
      },
    });
  }

  return findings;
}

/**
 * Check for unrestricted selfdestruct (also covered in access-control, but from a different angle).
 */
function checkSelfdestruct(ast) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    if (!fn.body) continue;
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    const calls = collectNodes(fn.body, 'FunctionCall');
    for (const call of calls) {
      if (call.expression && call.expression.type === 'Identifier') {
        if (['selfdestruct', 'suicide'].includes(call.expression.name)) {
          findings.push({
            id: `${ANALYZER_ID}-007`,
            title: 'Use of selfdestruct',
            severity: 'medium',
            description:
              `Function ${contractName}.${fnName}() calls ${call.expression.name}() at line ` +
              `${call.loc ? call.loc.start.line : '?'}. selfdestruct is deprecated (EIP-6049) ` +
              `and its behavior may change in future hard forks.`,
            line: call.loc ? call.loc.start.line : null,
            recommendation:
              'Avoid using selfdestruct. It is deprecated since the Dencun hard fork. Consider using ' +
              'a pause mechanism or contract migration pattern instead.',
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Main common vulnerability analyzer.
 * @param {object} ast - Parsed Solidity AST
 * @param {string} source - Original source code
 * @returns {Array} Array of findings
 */
function analyze(ast, source) {
  const findings = [];

  findings.push(...checkUncheckedTransfers(ast));
  findings.push(...checkTxOrigin(ast));
  findings.push(...checkFloatingPragma(ast));
  findings.push(...checkIntegerOverflow(ast, source));
  findings.push(...checkTimestampDependency(ast));
  findings.push(...checkUninitializedStorage(ast));
  findings.push(...checkSelfdestruct(ast));

  return findings;
}

module.exports = { analyze };
