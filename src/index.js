'use strict';

const { parseContract, extractFunctions, extractStateVars, extractModifiers } = require('./parser');
const reentrancyAnalyzer = require('./analyzers/reentrancy');
const accessControlAnalyzer = require('./analyzers/access-control');
const flashLoanAnalyzer = require('./analyzers/flash-loan');
const commonAnalyzer = require('./analyzers/common');
const { formatConsole, formatJSON, formatMarkdown, sortFindings, countBySeverity, SEVERITY_ORDER } = require('./reporter');

/**
 * All available analyzers.
 */
const ANALYZERS = [
  { name: 'reentrancy', module: reentrancyAnalyzer },
  { name: 'access-control', module: accessControlAnalyzer },
  { name: 'flash-loan', module: flashLoanAnalyzer },
  { name: 'common', module: commonAnalyzer },
];

/**
 * Audit a single Solidity source file.
 *
 * @param {string} sourceCode - Raw Solidity source code
 * @param {object} [options] - Audit options
 * @param {string} [options.file] - File name/path for reference in findings
 * @param {string} [options.severity] - Minimum severity filter: 'low' | 'medium' | 'high' | 'critical'
 * @param {string[]} [options.analyzers] - Which analyzers to run (default: all)
 * @returns {Array} Array of finding objects
 */
function audit(sourceCode, options = {}) {
  const { file = null, severity = null, analyzers: analyzerNames = null } = options;

  // Parse the source code into an AST
  let ast;
  try {
    ast = parseContract(sourceCode);
  } catch (err) {
    return [
      {
        id: 'PARSE-ERROR',
        title: 'Parse Error',
        severity: 'info',
        description: `Failed to parse Solidity source: ${err.message}`,
        file,
        line: null,
        recommendation: 'Fix syntax errors before running the audit.',
      },
    ];
  }

  // Select analyzers to run
  let selectedAnalyzers = ANALYZERS;
  if (analyzerNames && analyzerNames.length > 0) {
    selectedAnalyzers = ANALYZERS.filter((a) => analyzerNames.includes(a.name));
  }

  // Run all selected analyzers
  let findings = [];
  for (const analyzer of selectedAnalyzers) {
    try {
      const results = analyzer.module.analyze(ast, sourceCode);
      findings.push(...results);
    } catch (err) {
      findings.push({
        id: `${analyzer.name.toUpperCase()}-ERROR`,
        title: `Analyzer Error: ${analyzer.name}`,
        severity: 'info',
        description: `The ${analyzer.name} analyzer encountered an error: ${err.message}`,
        file,
        line: null,
        recommendation: 'This may indicate a parser limitation. Please report this issue.',
      });
    }
  }

  // Attach file info to all findings
  if (file) {
    findings = findings.map((f) => ({ ...f, file: f.file || file }));
  }

  // Filter by minimum severity
  if (severity) {
    const minOrder = SEVERITY_ORDER[severity] || 0;
    findings = findings.filter((f) => (SEVERITY_ORDER[f.severity] || 0) >= minOrder);
  }

  // De-duplicate findings with the same id + line + file
  const seen = new Set();
  findings = findings.filter((f) => {
    const key = `${f.id}:${f.file}:${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return sortFindings(findings);
}

/**
 * Audit multiple files.
 *
 * @param {Array<{file: string, source: string}>} files - Array of file objects
 * @param {object} [options] - Audit options
 * @returns {Array} Combined array of findings from all files
 */
function auditFiles(files, options = {}) {
  let allFindings = [];
  for (const { file, source } of files) {
    const findings = audit(source, { ...options, file });
    allFindings.push(...findings);
  }
  return sortFindings(allFindings);
}

module.exports = {
  audit,
  auditFiles,
  parseContract,
  extractFunctions,
  extractStateVars,
  extractModifiers,
  formatConsole,
  formatJSON,
  formatMarkdown,
  countBySeverity,
  ANALYZERS: ANALYZERS.map((a) => a.name),
};
