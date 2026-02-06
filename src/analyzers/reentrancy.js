'use strict';

const { visit, extractFunctions, collectNodes } = require('../parser');

const ANALYZER_ID = 'REENTRANCY';

/**
 * Check if a node represents an external call.
 * Matches: address.call{value:}(), address.send(), address.transfer(),
 * and arbitrary .call() on addresses.
 */
function isExternalCall(node) {
  if (node.type === 'FunctionCall') {
    const expr = node.expression;

    // address.call{value: ...}(...)  — NameValueExpression wraps the callee
    if (expr && expr.type === 'NameValueExpression') {
      const inner = expr.expression;
      if (inner && inner.type === 'MemberAccess') {
        const name = inner.memberName;
        if (['call', 'delegatecall', 'staticcall'].includes(name)) {
          return { kind: 'low-level-call', memberName: name, node };
        }
      }
    }

    // address.call(...), address.send(...), address.transfer(...)
    if (expr && expr.type === 'MemberAccess') {
      const name = expr.memberName;
      if (['call', 'delegatecall', 'send', 'transfer'].includes(name)) {
        return { kind: 'low-level-call', memberName: name, node };
      }
    }

    // someContract.someFunction(...) — interface call
    if (expr && expr.type === 'MemberAccess') {
      const base = expr.expression;
      // If the base is an identifier (likely a contract variable) and it's
      // not a well-known library like SafeMath
      if (base && base.type === 'Identifier') {
        // Heuristic: external contract calls on state variables
        return { kind: 'contract-call', memberName: expr.memberName, node };
      }
    }
  }
  return null;
}

/**
 * Check if a node is a state variable assignment.
 */
function isStateAssignment(node) {
  if (node.type === 'ExpressionStatement' && node.expression) {
    const expr = node.expression;
    // Simple assignment: stateVar = ...
    if (
      expr.type === 'BinaryOperation' &&
      ['=', '+=', '-=', '*=', '/='].includes(expr.operator)
    ) {
      if (expr.left && expr.left.type === 'Identifier') {
        return { variable: expr.left.name, node };
      }
      // mapping[key] = ...  or  array[idx] = ...
      if (expr.left && expr.left.type === 'IndexAccess') {
        return { variable: '(mapping/array)', node };
      }
      // struct.field = ...
      if (expr.left && expr.left.type === 'MemberAccess') {
        return { variable: expr.left.memberName, node };
      }
    }
  }
  return null;
}

/**
 * Check if a function has a nonReentrant-style modifier.
 */
function hasReentrancyGuard(fnNode) {
  if (!fnNode.modifiers || fnNode.modifiers.length === 0) return false;
  const guardNames = [
    'nonreentrant',
    'nonReentrant',
    'noReentrancy',
    'lock',
    'mutex',
  ];
  return fnNode.modifiers.some(
    (mod) =>
      mod.name && guardNames.some((g) => mod.name.toLowerCase().includes(g.toLowerCase()))
  );
}

/**
 * Analyze a single function body for reentrancy: external call before state change.
 */
function analyzeFunctionBody(fnNode, contractName) {
  const findings = [];
  if (!fnNode.body || !fnNode.body.statements) return findings;

  const statements = fnNode.body.statements;
  const fnName = fnNode.name || (fnNode.isConstructor ? 'constructor' : fnNode.isReceiveEther ? 'receive' : 'fallback');

  // Walk statements in order. Track whether we've seen an external call.
  let externalCallSeen = null;

  for (const stmt of statements) {
    // Collect all function calls within this statement
    const calls = collectNodes(stmt, 'FunctionCall');
    for (const callNode of calls) {
      const ext = isExternalCall(callNode);
      if (ext && !externalCallSeen) {
        externalCallSeen = {
          ...ext,
          line: callNode.loc ? callNode.loc.start.line : null,
        };
      }
    }

    // If we already saw an external call, look for state assignments after it
    if (externalCallSeen) {
      const assignment = isStateAssignment(stmt);
      if (assignment) {
        const line = stmt.loc ? stmt.loc.start.line : null;
        findings.push({
          id: `${ANALYZER_ID}-001`,
          title: 'Potential Reentrancy Vulnerability',
          severity: 'critical',
          description:
            `In ${contractName}.${fnName}(): external call at line ${externalCallSeen.line} ` +
            `(${externalCallSeen.memberName}) is followed by a state change to '${assignment.variable}' at line ${line}. ` +
            `An attacker can re-enter the function before the state update completes.`,
          line: externalCallSeen.line,
          recommendation:
            'Apply the checks-effects-interactions pattern: update state variables before making external calls. ' +
            'Alternatively, use OpenZeppelin\'s ReentrancyGuard with the nonReentrant modifier.',
        });
      }
    }
  }

  return findings;
}

/**
 * Main reentrancy analyzer.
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

    // Skip view/pure functions - they cannot modify state
    if (fn.stateMutability === 'view' || fn.stateMutability === 'pure') continue;

    // Check for external calls in function body
    if (!fn.body || !fn.body.statements) continue;

    const bodyFindings = analyzeFunctionBody(fn, contractName);

    // If the function makes external calls and has no reentrancy guard
    if (bodyFindings.length > 0 && !hasReentrancyGuard(fn)) {
      for (const f of bodyFindings) {
        findings.push(f);
      }

      // Additional finding: missing guard
      findings.push({
        id: `${ANALYZER_ID}-002`,
        title: 'Missing Reentrancy Guard',
        severity: 'high',
        description:
          `Function ${contractName}.${fnName}() makes external calls and modifies state ` +
          `but does not use a nonReentrant modifier.`,
        line: fn.loc ? fn.loc.start.line : null,
        recommendation:
          'Add a nonReentrant modifier from OpenZeppelin\'s ReentrancyGuard to prevent reentrant calls.',
      });
    } else if (bodyFindings.length > 0 && hasReentrancyGuard(fn)) {
      // Still flag the pattern but at lower severity since guard exists
      findings.push({
        id: `${ANALYZER_ID}-003`,
        title: 'State Change After External Call (Guard Present)',
        severity: 'low',
        description:
          `Function ${contractName}.${fnName}() has a reentrancy guard but still modifies ` +
          `state after an external call. Consider reordering for defense-in-depth.`,
        line: fn.loc ? fn.loc.start.line : null,
        recommendation:
          'Even with a reentrancy guard, follow the checks-effects-interactions pattern as a best practice.',
      });
    }

    // Check for .send() or .transfer() which have gas limits but are still risky
    const allCalls = collectNodes(fn.body, 'FunctionCall');
    for (const callNode of allCalls) {
      const ext = isExternalCall(callNode);
      if (ext && ext.kind === 'low-level-call' && ext.memberName === 'call') {
        // Check if return value is checked
        // This is hard to detect perfectly, but we flag raw .call{value}
        const line = callNode.loc ? callNode.loc.start.line : null;
        let alreadyFlagged = findings.some(
          (f) => f.id === `${ANALYZER_ID}-001` && f.line === line
        );
        if (!alreadyFlagged) {
          findings.push({
            id: `${ANALYZER_ID}-004`,
            title: 'Low-Level call() Usage',
            severity: 'medium',
            description:
              `Function ${contractName}.${fnName}() uses low-level .call() at line ${line}. ` +
              `This forwards all gas and enables reentrancy.`,
            line,
            recommendation:
              'Prefer using .transfer() or .send() for simple ETH transfers, or use ' +
              'the checks-effects-interactions pattern with a reentrancy guard if .call() is necessary.',
          });
        }
      }
    }
  }

  return findings;
}

module.exports = { analyze };
