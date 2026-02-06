'use strict';

const { visit, extractFunctions, collectNodes } = require('../parser');

const ANALYZER_ID = 'FLASH';

/**
 * Known DEX / AMM pool function names that return spot prices.
 */
const SPOT_PRICE_FUNCTIONS = [
  'getreserves',
  'getamountout',
  'getamountin',
  'getprice',
  'spot_price',
  'spotprice',
  'calculateprice',
  'getspot',
  'getrate',
  'latestanswer',  // Chainlink — fine with TWAP but risky if used alone in a single block
  'balanceof',      // using balanceOf for price calc is dangerous
];

/**
 * TWAP / time-weighted oracle function names (safe patterns).
 */
const TWAP_FUNCTIONS = [
  'consult',
  'gettwap',
  'twap',
  'observe',
  'cumulativeprices',
  'cumulativepricelast',
  'pricecumulativelast',
  'gettimeweightedaverage',
];

/**
 * Known flash loan callback function signatures.
 */
const FLASH_LOAN_CALLBACKS = [
  'executeOperation',       // Aave
  'onFlashLoan',            // ERC-3156
  'uniswapV2Call',          // Uniswap V2
  'uniswapV3FlashCallback', // Uniswap V3
  'pancakeCall',            // PancakeSwap
  'callFunction',           // dYdX
  'receiveFlashLoan',       // Balancer
];

/**
 * Check if a function call is reading a spot price from a pool.
 */
function isSpotPriceRead(node) {
  if (node.type !== 'FunctionCall') return null;
  const expr = node.expression;

  if (expr && expr.type === 'MemberAccess') {
    const name = expr.memberName;
    if (name && SPOT_PRICE_FUNCTIONS.some((fn) => name.toLowerCase().includes(fn.toLowerCase()))) {
      return { name, node };
    }
  }

  if (expr && expr.type === 'Identifier') {
    const name = expr.name;
    if (name && SPOT_PRICE_FUNCTIONS.some((fn) => name.toLowerCase().includes(fn.toLowerCase()))) {
      return { name, node };
    }
  }

  return null;
}

/**
 * Check if a function uses TWAP / time-weighted pricing.
 */
function usesTWAP(fnNode) {
  if (!fnNode.body) return false;
  const calls = collectNodes(fnNode.body, 'FunctionCall');
  for (const call of calls) {
    const expr = call.expression;
    let name = null;
    if (expr && expr.type === 'MemberAccess') {
      name = expr.memberName;
    } else if (expr && expr.type === 'Identifier') {
      name = expr.name;
    }
    if (name && TWAP_FUNCTIONS.some((tw) => name.toLowerCase().includes(tw.toLowerCase()))) {
      return true;
    }
  }
  return false;
}

/**
 * Check if a flash loan callback validates the initiator.
 * Look for require(msg.sender == <pool>) or require(initiator == address(this)).
 */
function hasCallbackValidation(fnNode) {
  if (!fnNode.body || !fnNode.body.statements) return false;

  let hasValidation = false;
  visit(fnNode.body, {
    FunctionCall(node) {
      if (
        node.expression &&
        node.expression.type === 'Identifier' &&
        node.expression.name === 'require'
      ) {
        // Check if require references msg.sender or initiator
        const allIdentifiers = collectNodes(node, 'Identifier');
        const allMemberAccess = collectNodes(node, 'MemberAccess');

        const hasInitiatorCheck = allIdentifiers.some(
          (id) => id.name === 'initiator' || id.name === '_initiator'
        );
        const hasSenderCheck = allMemberAccess.some(
          (ma) =>
            ma.memberName === 'sender' &&
            ma.expression &&
            ma.expression.type === 'Identifier' &&
            ma.expression.name === 'msg'
        );

        if (hasInitiatorCheck || hasSenderCheck) {
          hasValidation = true;
        }
      }
    },
  });

  return hasValidation;
}

/**
 * Detect price calculation using balanceOf — a sign of spot price manipulation risk.
 * Pattern: price = tokenA.balanceOf(pool) / tokenB.balanceOf(pool)
 */
function detectBalanceBasedPricing(fnNode, contractName) {
  const findings = [];
  const fnName = fnNode.name || 'unknown';

  if (!fnNode.body) return findings;

  const calls = collectNodes(fnNode.body, 'FunctionCall');
  let balanceOfCount = 0;
  let balanceOfLine = null;

  for (const call of calls) {
    const expr = call.expression;
    if (expr && expr.type === 'MemberAccess' && expr.memberName === 'balanceOf') {
      balanceOfCount++;
      if (!balanceOfLine && call.loc) {
        balanceOfLine = call.loc.start.line;
      }
    }
  }

  // If multiple balanceOf calls in one function, likely computing price from reserves
  if (balanceOfCount >= 2) {
    // Check for division — price = balance1 / balance2
    const binaryOps = collectNodes(fnNode.body, 'BinaryOperation');
    const hasDivision = binaryOps.some((op) => op.operator === '/' || op.operator === '*');
    if (hasDivision) {
      findings.push({
        id: `${ANALYZER_ID}-003`,
        title: 'Price Calculated from Token Balances',
        severity: 'high',
        description:
          `Function ${contractName}.${fnName}() computes price using balanceOf() ` +
          `calls (line ${balanceOfLine}). This spot price can be manipulated within a single ` +
          `transaction using flash loans to temporarily skew pool balances.`,
        line: balanceOfLine,
        recommendation:
          'Use a time-weighted average price (TWAP) oracle such as Uniswap V3 TWAP ' +
          'or Chainlink price feeds instead of computing prices from spot balances.',
      });
    }
  }

  return findings;
}

/**
 * Main flash loan vulnerability analyzer.
 * @param {object} ast - Parsed Solidity AST
 * @param {string} source - Original source code
 * @returns {Array} Array of findings
 */
function analyze(ast, source) {
  const findings = [];
  const functions = extractFunctions(ast);

  for (const fn of functions) {
    const contractName = fn._contractName || 'Unknown';
    const fnName = fn.name || (fn.isConstructor ? 'constructor' : 'fallback');

    if (!fn.body) continue;

    // 1. Detect spot price reads without TWAP
    const calls = collectNodes(fn.body, 'FunctionCall');
    const spotReads = [];
    for (const call of calls) {
      const spot = isSpotPriceRead(call);
      if (spot) spotReads.push(spot);
    }

    if (spotReads.length > 0 && !usesTWAP(fn)) {
      for (const spot of spotReads) {
        const line = spot.node.loc ? spot.node.loc.start.line : null;
        findings.push({
          id: `${ANALYZER_ID}-001`,
          title: 'Spot Price Oracle Manipulation Risk',
          severity: 'high',
          description:
            `Function ${contractName}.${fnName}() reads a spot price via ${spot.name}() ` +
            `at line ${line} without using a TWAP oracle. A flash loan attacker can ` +
            `manipulate the spot price in a single transaction to exploit this contract.`,
          line,
          recommendation:
            'Replace single-block spot price reads with a time-weighted average price (TWAP) ' +
            'oracle. Consider using Uniswap V3\'s built-in TWAP or Chainlink price feeds ' +
            'with appropriate staleness checks.',
        });
      }
    }

    // 2. Detect flash loan callback functions without initiator validation
    if (fnName && FLASH_LOAN_CALLBACKS.some((cb) => fnName === cb)) {
      if (!hasCallbackValidation(fn)) {
        findings.push({
          id: `${ANALYZER_ID}-002`,
          title: 'Flash Loan Callback Missing Validation',
          severity: 'high',
          description:
            `Flash loan callback ${contractName}.${fnName}() does not validate ` +
            `that msg.sender is the expected lending pool or that the initiator is ` +
            `this contract. An attacker can call this function directly to exploit ` +
            `the callback logic.`,
          line: fn.loc ? fn.loc.start.line : null,
          recommendation:
            'Add validation at the start of the callback: ' +
            'require(msg.sender == address(lendingPool), "Invalid caller") and ' +
            'require(initiator == address(this), "Invalid initiator").',
        });
      }
    }

    // 3. Detect balance-based pricing patterns
    const balanceFindings = detectBalanceBasedPricing(fn, contractName);
    findings.push(...balanceFindings);
  }

  return findings;
}

module.exports = { analyze };
