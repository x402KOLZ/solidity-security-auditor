'use strict';

const { visit, extractFunctions, extractContracts, collectNodes } = require('../parser');

const ANALYZER_ID = 'ACCESS';

/**
 * Sensitive function name patterns that should have access control.
 */
const SENSITIVE_PATTERNS = [
  { regex: /selfdestruct|suicide/i, reason: 'calls selfdestruct' },
  { regex: /withdraw/i, reason: 'handles fund withdrawal' },
  { regex: /mint/i, reason: 'can create new tokens' },
  { regex: /burn/i, reason: 'can destroy tokens' },
  { regex: /pause|unpause/i, reason: 'can pause/unpause the contract' },
  { regex: /setOwner|transferOwnership|changeOwner/i, reason: 'modifies ownership' },
  { regex: /setAdmin|addAdmin|removeAdmin/i, reason: 'modifies admin roles' },
  { regex: /upgrade|setImplementation/i, reason: 'can upgrade the contract' },
  { regex: /setPrice|setFee|setRate/i, reason: 'modifies financial parameters' },
  { regex: /emergenc/i, reason: 'emergency function' },
];

/**
 * Known access control modifier names.
 */
const ACCESS_MODIFIERS = [
  'onlyowner',
  'onlyadmin',
  'onlyrole',
  'onlyauthorized',
  'onlyminter',
  'onlygovernance',
  'onlyoperator',
  'onlymanager',
  'auth',
  'restricted',
  'requiresauth',
];

/**
 * Check if a function has any access control modifier.
 */
function hasAccessControl(fnNode) {
  if (!fnNode.modifiers || fnNode.modifiers.length === 0) return false;
  return fnNode.modifiers.some((mod) => {
    if (!mod.name) return false;
    const lowerName = mod.name.toLowerCase();
    return ACCESS_MODIFIERS.some((ac) => lowerName.includes(ac));
  });
}

/**
 * Check if a function body contains a require/revert that references msg.sender.
 * This is a heuristic for inline access control.
 */
function hasInlineAccessControl(fnNode) {
  if (!fnNode.body || !fnNode.body.statements) return false;

  let found = false;
  visit(fnNode.body, {
    FunctionCall(node) {
      // require(msg.sender == owner, ...) pattern
      if (node.expression && node.expression.type === 'Identifier') {
        if (['require', 'revert'].includes(node.expression.name)) {
          // Check if arguments reference msg.sender
          const allNodes = collectNodes(node, 'MemberAccess');
          for (const ma of allNodes) {
            if (
              ma.memberName === 'sender' &&
              ma.expression &&
              ma.expression.type === 'Identifier' &&
              ma.expression.name === 'msg'
            ) {
              found = true;
            }
          }
        }
      }
    },
    // Also check if-revert pattern
    IfStatement(node) {
      const allNodes = collectNodes(node, 'MemberAccess');
      for (const ma of allNodes) {
        if (
          ma.memberName === 'sender' &&
          ma.expression &&
          ma.expression.type === 'Identifier' &&
          ma.expression.name === 'msg'
        ) {
          // Check if the if-body contains revert
          const reverts = collectNodes(node, 'FunctionCall');
          for (const r of reverts) {
            if (r.expression && r.expression.type === 'Identifier' && r.expression.name === 'revert') {
              found = true;
            }
          }
        }
      }
    },
  });

  return found;
}

/**
 * Check if the function body contains selfdestruct calls.
 */
function containsSelfdestruct(fnNode) {
  if (!fnNode.body) return false;
  const calls = collectNodes(fnNode.body, 'FunctionCall');
  for (const call of calls) {
    if (call.expression && call.expression.type === 'Identifier') {
      if (['selfdestruct', 'suicide'].includes(call.expression.name)) {
        return call;
      }
    }
  }
  return null;
}

/**
 * Check if a function modifies state (writes to state variables).
 * Heuristic: looks for assignments, push, delete, etc.
 */
function modifiesState(fnNode) {
  if (!fnNode.body) return false;
  if (fnNode.stateMutability === 'view' || fnNode.stateMutability === 'pure') return false;

  let modified = false;
  visit(fnNode.body, {
    ExpressionStatement(node) {
      if (node.expression && node.expression.type === 'BinaryOperation') {
        if (['=', '+=', '-=', '*=', '/=', '%='].includes(node.expression.operator)) {
          modified = true;
        }
      }
    },
  });
  return modified;
}

/**
 * Check for missing zero-address validation on ownership transfer.
 */
function checkZeroAddressValidation(fnNode, contractName) {
  const findings = [];
  const fnName = fnNode.name || '';

  // Only check ownership-related functions
  if (!/setOwner|transferOwnership|changeOwner|setAdmin/i.test(fnName)) {
    return findings;
  }

  if (!fnNode.body || !fnNode.body.statements) return findings;

  // Check if there's a require(newOwner != address(0)) or similar
  let hasZeroCheck = false;
  visit(fnNode.body, {
    FunctionCall(node) {
      if (node.expression && node.expression.type === 'Identifier' && node.expression.name === 'require') {
        // Look for address(0) comparison in args
        const allNodes = collectNodes(node, 'NumberLiteral');
        for (const nl of allNodes) {
          if (nl.number === '0') {
            hasZeroCheck = true;
          }
        }
        // Also check for FunctionCall to address(0)
        const funcCalls = collectNodes(node, 'FunctionCall');
        for (const fc of funcCalls) {
          if (fc.expression && fc.expression.type === 'TypeConversion') {
            hasZeroCheck = true;
          }
          if (fc.expression && fc.expression.type === 'Identifier' && fc.expression.name === 'address') {
            hasZeroCheck = true;
          }
        }
      }
    },
  });

  if (!hasZeroCheck) {
    findings.push({
      id: `${ANALYZER_ID}-003`,
      title: 'Missing Zero-Address Check on Ownership Transfer',
      severity: 'high',
      description:
        `Function ${contractName}.${fnName}() transfers ownership without ` +
        `validating that the new address is not address(0). This could permanently ` +
        `lock the contract by setting a zero-address owner.`,
      line: fnNode.loc ? fnNode.loc.start.line : null,
      recommendation:
        'Add a require statement to check that the new owner address is not the zero address: ' +
        'require(newOwner != address(0), "New owner cannot be zero address")',
    });
  }

  return findings;
}

/**
 * Main access control analyzer.
 * @param {object} ast - Parsed Solidity AST
 * @param {string} source - Original source code
 * @returns {Array} Array of findings
 */
function analyze(ast, source) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : fn.isReceiveEther ? 'receive' : 'fallback');
    const visibility = fn.visibility || 'public';

    // Skip constructors, view, and pure functions
    if (fn.isConstructor) continue;
    if (fn.stateMutability === 'view' || fn.stateMutability === 'pure') continue;
    // Skip private/internal functions (cannot be called externally)
    if (visibility === 'private' || visibility === 'internal') continue;

    const isProtected = hasAccessControl(fn) || hasInlineAccessControl(fn);

    // Check sensitive function names without access control
    for (const pattern of SENSITIVE_PATTERNS) {
      if (pattern.regex.test(fnName) && !isProtected) {
        findings.push({
          id: `${ANALYZER_ID}-001`,
          title: 'Missing Access Control on Sensitive Function',
          severity: 'high',
          description:
            `Function ${contractName}.${fnName}() is ${visibility} and ${pattern.reason}, ` +
            `but has no access control modifier or inline authorization check. ` +
            `Any address can call this function.`,
          line: fn.loc ? fn.loc.start.line : null,
          recommendation:
            'Add an access control modifier such as onlyOwner, or use OpenZeppelin\'s ' +
            'AccessControl or Ownable contracts to restrict who can call this function.',
        });
        break; // One finding per function for name-based detection
      }
    }

    // Check for unprotected selfdestruct
    const selfdestructCall = containsSelfdestruct(fn);
    if (selfdestructCall && !isProtected) {
      findings.push({
        id: `${ANALYZER_ID}-002`,
        title: 'Unrestricted selfdestruct',
        severity: 'critical',
        description:
          `Function ${contractName}.${fnName}() contains selfdestruct and is ` +
          `callable by anyone. An attacker can destroy the contract and steal all ETH.`,
        line: selfdestructCall.loc ? selfdestructCall.loc.start.line : null,
        recommendation:
          'Add strict access control (e.g., onlyOwner) to any function that calls selfdestruct. ' +
          'Consider removing selfdestruct entirely, as it is deprecated in newer Solidity versions.',
      });
    }

    // Check for missing zero-address checks on ownership transfers
    const zeroAddrFindings = checkZeroAddressValidation(fn, contractName);
    findings.push(...zeroAddrFindings);

    // Check public/external state-changing functions without any protection
    // Only flag if function name does NOT match a sensitive pattern (those are caught above)
    if (
      !isProtected &&
      (visibility === 'public' || visibility === 'external') &&
      fn.stateMutability === 'payable'
    ) {
      const alreadyFlagged = SENSITIVE_PATTERNS.some((p) => p.regex.test(fnName));
      if (!alreadyFlagged) {
        findings.push({
          id: `${ANALYZER_ID}-004`,
          title: 'Payable Function Without Access Control',
          severity: 'medium',
          description:
            `Function ${contractName}.${fnName}() is payable and ${visibility} ` +
            `without access control. Verify that unrestricted ETH deposits are intended.`,
          line: fn.loc ? fn.loc.start.line : null,
          recommendation:
            'If this function should not accept ETH from anyone, add access control. ' +
            'If it is intentionally open, document this design choice.',
        });
      }
    }
  }

  return findings;
}

module.exports = { analyze };
