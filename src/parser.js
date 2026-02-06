'use strict';

const parser = require('@solidity-parser/parser');

/**
 * Parse Solidity source code into an AST.
 * @param {string} source - Raw Solidity source code
 * @returns {object} Parsed AST with location info
 */
function parseContract(source) {
  try {
    const ast = parser.parse(source, {
      tolerant: true,
      loc: true,
      range: true,
    });
    return ast;
  } catch (err) {
    throw new Error(`Solidity parse error: ${err.message}`);
  }
}

/**
 * Recursively visit all nodes in the AST.
 * @param {object} node - AST node
 * @param {object} visitors - Map of nodeType -> callback(node, parent)
 * @param {object|null} parent - Parent node
 */
function visit(node, visitors, parent = null) {
  if (!node || typeof node !== 'object') return;

  if (node.type && visitors[node.type]) {
    visitors[node.type](node, parent);
  }

  // Catch-all visitor
  if (node.type && visitors['*']) {
    visitors['*'](node, parent);
  }

  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'range') continue;
    const child = node[key];
    if (Array.isArray(child)) {
      child.forEach((c) => {
        if (c && typeof c === 'object' && c.type) {
          visit(c, visitors, node);
        }
      });
    } else if (child && typeof child === 'object' && child.type) {
      visit(child, visitors, node);
    }
  }
}

/**
 * Extract all function definitions from the AST.
 * @param {object} ast - Parsed Solidity AST
 * @returns {Array} Array of function definition nodes with contract context
 */
function extractFunctions(ast) {
  const functions = [];

  visit(ast, {
    ContractDefinition(contractNode) {
      if (!contractNode.subNodes) return;
      for (const sub of contractNode.subNodes) {
        if (sub.type === 'FunctionDefinition') {
          functions.push({
            ...sub,
            _contractName: contractNode.name,
            _contractKind: contractNode.kind,
          });
        }
      }
    },
  });

  return functions;
}

/**
 * Extract all state variable declarations from the AST.
 * @param {object} ast - Parsed Solidity AST
 * @returns {Array} Array of state variable declaration nodes with contract context
 */
function extractStateVars(ast) {
  const vars = [];

  visit(ast, {
    ContractDefinition(contractNode) {
      if (!contractNode.subNodes) return;
      for (const sub of contractNode.subNodes) {
        if (sub.type === 'StateVariableDeclaration') {
          vars.push({
            ...sub,
            _contractName: contractNode.name,
          });
        }
      }
    },
  });

  return vars;
}

/**
 * Extract all modifier definitions from the AST.
 * @param {object} ast - Parsed Solidity AST
 * @returns {Array} Array of modifier definition nodes with contract context
 */
function extractModifiers(ast) {
  const modifiers = [];

  visit(ast, {
    ContractDefinition(contractNode) {
      if (!contractNode.subNodes) return;
      for (const sub of contractNode.subNodes) {
        if (sub.type === 'ModifierDefinition') {
          modifiers.push({
            ...sub,
            _contractName: contractNode.name,
          });
        }
      }
    },
  });

  return modifiers;
}

/**
 * Extract all contract definitions from the AST.
 * @param {object} ast - Parsed Solidity AST
 * @returns {Array} Array of contract definition nodes
 */
function extractContracts(ast) {
  const contracts = [];
  visit(ast, {
    ContractDefinition(node) {
      contracts.push(node);
    },
  });
  return contracts;
}

/**
 * Extract pragma directives from the AST.
 * @param {object} ast - Parsed Solidity AST
 * @returns {Array} Array of pragma directive nodes
 */
function extractPragmas(ast) {
  const pragmas = [];
  visit(ast, {
    PragmaDirective(node) {
      pragmas.push(node);
    },
  });
  return pragmas;
}

/**
 * Collect all nodes of a given type within a subtree.
 * @param {object} rootNode - Root of the subtree
 * @param {string} nodeType - The AST node type to collect
 * @returns {Array} Matching nodes
 */
function collectNodes(rootNode, nodeType) {
  const results = [];
  visit(rootNode, {
    [nodeType](node) {
      results.push(node);
    },
  });
  return results;
}

/**
 * Collect all nodes within a subtree, returned in traversal order.
 * @param {object} rootNode - Root of the subtree
 * @returns {Array} All nodes in order
 */
function collectAllNodes(rootNode) {
  const results = [];
  visit(rootNode, {
    '*'(node) {
      results.push(node);
    },
  });
  return results;
}

module.exports = {
  parseContract,
  visit,
  extractFunctions,
  extractStateVars,
  extractModifiers,
  extractContracts,
  extractPragmas,
  collectNodes,
  collectAllNodes,
};
