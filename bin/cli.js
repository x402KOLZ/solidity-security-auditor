#!/usr/bin/env node
'use strict';

const { Command } = require('commander');
const chalk = require('chalk');
const { glob } = require('glob');
const path = require('path');
const fs = require('fs');
const { audit, auditFiles, formatConsole, formatJSON, formatMarkdown, countBySeverity } = require('../src/index');

const program = new Command();

program
  .name('spectr-audit')
  .description(chalk.bold('SPECTR Solidity Security Auditor') + ' - Scan smart contracts for vulnerabilities')
  .version('1.0.0');

/**
 * Resolve Solidity files from a path (file or directory).
 */
async function resolveSolFiles(targetPath) {
  const resolved = path.resolve(targetPath);

  if (!fs.existsSync(resolved)) {
    console.error(chalk.red(`Error: Path not found: ${resolved}`));
    process.exit(1);
  }

  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    if (!resolved.endsWith('.sol')) {
      console.error(chalk.red('Error: File must have a .sol extension'));
      process.exit(1);
    }
    return [resolved];
  }

  if (stat.isDirectory()) {
    const pattern = path.join(resolved, '**', '*.sol').replace(/\\/g, '/');
    const files = await glob(pattern, { nodir: true });
    if (files.length === 0) {
      console.error(chalk.yellow(`Warning: No .sol files found in ${resolved}`));
      process.exit(0);
    }
    return files;
  }

  console.error(chalk.red('Error: Path is neither a file nor a directory'));
  process.exit(1);
}

/**
 * Load and prepare files for auditing.
 */
function loadFiles(filePaths) {
  return filePaths.map((fp) => ({
    file: fp,
    source: fs.readFileSync(fp, 'utf-8'),
  }));
}

/**
 * Print the SPECTR banner.
 */
function printBanner() {
  console.log('');
  console.log(chalk.cyan.bold('   _____ ____  _______________  '));
  console.log(chalk.cyan.bold('  / ___// __ \\/ ____/ ____/_  __/__ '));
  console.log(chalk.cyan.bold('  \\__ \\/ /_/ / __/ / /    / / / __/'));
  console.log(chalk.cyan.bold(' ___/ / ____/ /___/ /___ / / / /   '));
  console.log(chalk.cyan.bold('/____/_/   /_____/\\____//_/ /_/    '));
  console.log('');
  console.log(chalk.gray('  Solidity Smart Contract Security Auditor v1.0.0'));
  console.log(chalk.gray('  Built by SPECTR'));
  console.log('');
}

// ─── SCAN COMMAND ────────────────────────────────────────────────────────────

program
  .command('scan <path>')
  .description('Scan Solidity file(s) for vulnerabilities')
  .option('-s, --severity <level>', 'Minimum severity filter: low, medium, high, critical')
  .option('-v, --verbose', 'Show detailed output with recommendations', false)
  .option('--no-banner', 'Suppress the banner')
  .option('--analyzers <list>', 'Comma-separated list of analyzers to run (reentrancy,access-control,flash-loan,common)')
  .action(async (targetPath, opts) => {
    if (opts.banner !== false) printBanner();

    const filePaths = await resolveSolFiles(targetPath);
    const files = loadFiles(filePaths);

    console.log(chalk.gray(`  Scanning ${files.length} file(s)...`));
    console.log('');

    const options = {};
    if (opts.severity) options.severity = opts.severity;
    if (opts.analyzers) options.analyzers = opts.analyzers.split(',').map((a) => a.trim());

    const findings = auditFiles(files, options);

    // Group findings by file for display
    const byFile = {};
    for (const f of findings) {
      const key = f.file || 'unknown';
      if (!byFile[key]) byFile[key] = [];
      byFile[key].push(f);
    }

    for (const [file, fileFindings] of Object.entries(byFile)) {
      const relFile = path.relative(process.cwd(), file);
      console.log(chalk.cyan.bold(`  File: ${relFile}`));
      console.log(formatConsole(fileFindings, { verbose: opts.verbose }));
    }

    // Overall summary
    const counts = countBySeverity(findings);
    console.log(chalk.white.bold('  ============================================================'));
    console.log(chalk.white.bold('    Overall Summary'));
    console.log(chalk.white.bold('  ============================================================'));
    console.log(`  ${chalk.gray('Files scanned:')}  ${files.length}`);
    console.log(`  ${chalk.gray('Total findings:')} ${findings.length}`);
    if (counts.critical > 0) console.log(`  ${chalk.bgRed.white.bold(' CRITICAL ')} ${counts.critical}`);
    if (counts.high > 0) console.log(`  ${chalk.red.bold(' HIGH     ')} ${counts.high}`);
    if (counts.medium > 0) console.log(`  ${chalk.yellow.bold(' MEDIUM   ')} ${counts.medium}`);
    if (counts.low > 0) console.log(`  ${chalk.blue.bold(' LOW      ')} ${counts.low}`);
    console.log('');

    // Exit with non-zero if critical or high findings
    if (counts.critical > 0 || counts.high > 0) {
      process.exit(1);
    }
  });

// ─── REPORT COMMAND ──────────────────────────────────────────────────────────

program
  .command('report <path>')
  .description('Generate a full audit report')
  .option('-o, --output <file>', 'Output file path (supports .json and .md)')
  .option('-f, --format <type>', 'Report format: json, markdown, console', 'json')
  .option('-s, --severity <level>', 'Minimum severity filter: low, medium, high, critical')
  .option('--analyzers <list>', 'Comma-separated list of analyzers to run')
  .action(async (targetPath, opts) => {
    printBanner();

    const filePaths = await resolveSolFiles(targetPath);
    const files = loadFiles(filePaths);

    console.log(chalk.gray(`  Scanning ${files.length} file(s) for report generation...`));
    console.log('');

    const options = {};
    if (opts.severity) options.severity = opts.severity;
    if (opts.analyzers) options.analyzers = opts.analyzers.split(',').map((a) => a.trim());

    const findings = auditFiles(files, options);
    const meta = {
      files: filePaths,
      filesScanned: files.length,
    };

    // Determine format from --format or output extension
    let format = opts.format || 'json';
    if (opts.output) {
      if (opts.output.endsWith('.md')) format = 'markdown';
      else if (opts.output.endsWith('.json')) format = 'json';
    }

    let reportContent;
    switch (format) {
      case 'markdown':
      case 'md':
        reportContent = formatMarkdown(findings, meta);
        break;
      case 'json':
      default:
        reportContent = formatJSON(findings, meta);
        break;
    }

    if (opts.output) {
      const outPath = path.resolve(opts.output);
      fs.writeFileSync(outPath, reportContent, 'utf-8');
      console.log(chalk.green.bold(`  Report written to: ${outPath}`));
    } else {
      console.log(reportContent);
    }

    const counts = countBySeverity(findings);
    console.log('');
    console.log(chalk.gray(`  Summary: ${findings.length} finding(s) across ${files.length} file(s)`));
    if (counts.critical > 0) console.log(chalk.bgRed.white.bold(`  ${counts.critical} CRITICAL issue(s) require immediate attention`));
    console.log('');
  });

// ─── PARSE & RUN ─────────────────────────────────────────────────────────────

program.parse(process.argv);

// Show help if no command given
if (!process.argv.slice(2).length) {
  printBanner();
  program.outputHelp();
}
