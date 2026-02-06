'use strict';

const chalk = require('chalk');

/**
 * Severity color mapping.
 */
const SEVERITY_COLORS = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow.bold,
  low: chalk.blue.bold,
  info: chalk.gray,
};

/**
 * Severity sort order (higher = more severe).
 */
const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/**
 * Severity emoji/symbols for console.
 */
const SEVERITY_SYMBOLS = {
  critical: '[!!!]',
  high: '[!!]',
  medium: '[!]',
  low: '[~]',
  info: '[i]',
};

/**
 * Sort findings by severity (most severe first).
 */
function sortFindings(findings) {
  return [...findings].sort(
    (a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0)
  );
}

/**
 * Count findings by severity.
 */
function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  return counts;
}

/**
 * Format findings as pretty console output with colors.
 * @param {Array} findings - Array of finding objects
 * @param {object} options - Formatting options
 * @param {boolean} options.verbose - Show full details
 * @returns {string} Formatted console string
 */
function formatConsole(findings, options = {}) {
  if (findings.length === 0) {
    return chalk.green.bold('\n  No vulnerabilities detected. The contract looks clean.\n');
  }

  const sorted = sortFindings(findings);
  const counts = countBySeverity(findings);
  const lines = [];

  // Header
  lines.push('');
  lines.push(chalk.white.bold('  ============================================================'));
  lines.push(chalk.white.bold('    SPECTR Security Audit Report'));
  lines.push(chalk.white.bold('  ============================================================'));
  lines.push('');

  // Summary bar
  const summaryParts = [];
  if (counts.critical > 0) summaryParts.push(SEVERITY_COLORS.critical(` ${counts.critical} CRITICAL `));
  if (counts.high > 0) summaryParts.push(SEVERITY_COLORS.high(` ${counts.high} HIGH `));
  if (counts.medium > 0) summaryParts.push(SEVERITY_COLORS.medium(` ${counts.medium} MEDIUM `));
  if (counts.low > 0) summaryParts.push(SEVERITY_COLORS.low(` ${counts.low} LOW `));
  if (counts.info > 0) summaryParts.push(SEVERITY_COLORS.info(` ${counts.info} INFO `));

  lines.push('  ' + summaryParts.join('  '));
  lines.push(`  ${chalk.gray(`Total: ${findings.length} finding(s)`)}`);
  lines.push('');
  lines.push(chalk.gray('  ------------------------------------------------------------'));
  lines.push('');

  // Individual findings
  for (let i = 0; i < sorted.length; i++) {
    const f = sorted[i];
    const sevColor = SEVERITY_COLORS[f.severity] || chalk.white;
    const symbol = SEVERITY_SYMBOLS[f.severity] || '[?]';

    lines.push(`  ${sevColor(symbol)} ${chalk.white.bold(f.title)}`);
    lines.push(`     ${chalk.gray('ID:')} ${f.id}    ${chalk.gray('Severity:')} ${sevColor(f.severity.toUpperCase())}`);

    if (f.file) {
      lines.push(
        `     ${chalk.gray('File:')} ${chalk.cyan(f.file)}${f.line ? chalk.gray(':') + chalk.yellow(f.line) : ''}`
      );
    } else if (f.line) {
      lines.push(`     ${chalk.gray('Line:')} ${chalk.yellow(f.line)}`);
    }

    if (options.verbose || SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high) {
      lines.push(`     ${chalk.gray('Description:')}`);
      // Word-wrap description
      const words = f.description.split(' ');
      let currentLine = '       ';
      for (const word of words) {
        if (currentLine.length + word.length > 90) {
          lines.push(currentLine);
          currentLine = '       ' + word + ' ';
        } else {
          currentLine += word + ' ';
        }
      }
      if (currentLine.trim()) lines.push(currentLine);
    }

    if (options.verbose && f.recommendation) {
      lines.push(`     ${chalk.green('Recommendation:')}`);
      const words = f.recommendation.split(' ');
      let currentLine = '       ';
      for (const word of words) {
        if (currentLine.length + word.length > 90) {
          lines.push(currentLine);
          currentLine = '       ' + word + ' ';
        } else {
          currentLine += word + ' ';
        }
      }
      if (currentLine.trim()) lines.push(currentLine);
    }

    lines.push('');
  }

  lines.push(chalk.gray('  ------------------------------------------------------------'));
  lines.push(chalk.gray('  Audit by SPECTR | https://github.com/spectr'));
  lines.push('');

  return lines.join('\n');
}

/**
 * Format findings as structured JSON.
 * @param {Array} findings - Array of finding objects
 * @param {object} meta - Additional metadata (files scanned, timestamp, etc.)
 * @returns {string} JSON string
 */
function formatJSON(findings, meta = {}) {
  const sorted = sortFindings(findings);
  const counts = countBySeverity(findings);

  const report = {
    tool: '@spectr/solidity-security-auditor',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
    summary: {
      total: findings.length,
      ...counts,
    },
    ...meta,
    findings: sorted.map((f, i) => ({
      index: i + 1,
      id: f.id,
      title: f.title,
      severity: f.severity,
      description: f.description,
      file: f.file || null,
      line: f.line || null,
      recommendation: f.recommendation || null,
    })),
  };

  return JSON.stringify(report, null, 2);
}

/**
 * Format findings as a Markdown report.
 * @param {Array} findings - Array of finding objects
 * @param {object} meta - Additional metadata
 * @returns {string} Markdown string
 */
function formatMarkdown(findings, meta = {}) {
  const sorted = sortFindings(findings);
  const counts = countBySeverity(findings);
  const lines = [];

  lines.push('# SPECTR Security Audit Report');
  lines.push('');
  lines.push(`**Generated:** ${new Date().toISOString()}`);
  if (meta.files) {
    lines.push(`**Files Scanned:** ${meta.files.length}`);
  }
  lines.push('');

  // Summary table
  lines.push('## Summary');
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('|----------|-------|');
  lines.push(`| Critical | ${counts.critical} |`);
  lines.push(`| High     | ${counts.high} |`);
  lines.push(`| Medium   | ${counts.medium} |`);
  lines.push(`| Low      | ${counts.low} |`);
  lines.push(`| **Total**    | **${findings.length}** |`);
  lines.push('');

  if (findings.length === 0) {
    lines.push('> No vulnerabilities detected.');
    return lines.join('\n');
  }

  // Findings grouped by severity
  const severities = ['critical', 'high', 'medium', 'low', 'info'];
  for (const sev of severities) {
    const sevFindings = sorted.filter((f) => f.severity === sev);
    if (sevFindings.length === 0) continue;

    lines.push(`## ${sev.charAt(0).toUpperCase() + sev.slice(1)} Findings`);
    lines.push('');

    for (const f of sevFindings) {
      lines.push(`### ${f.id}: ${f.title}`);
      lines.push('');
      lines.push(`**Severity:** ${f.severity.toUpperCase()}`);
      if (f.file) lines.push(`**File:** \`${f.file}\`${f.line ? ` (Line ${f.line})` : ''}`);
      else if (f.line) lines.push(`**Line:** ${f.line}`);
      lines.push('');
      lines.push(f.description);
      lines.push('');
      if (f.recommendation) {
        lines.push(`**Recommendation:** ${f.recommendation}`);
        lines.push('');
      }
      lines.push('---');
      lines.push('');
    }
  }

  lines.push('');
  lines.push('*Report generated by [@spectr/solidity-security-auditor](https://github.com/spectr/solidity-security-auditor)*');

  return lines.join('\n');
}

module.exports = {
  formatConsole,
  formatJSON,
  formatMarkdown,
  sortFindings,
  countBySeverity,
  SEVERITY_ORDER,
};
