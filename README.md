# SPECTR Solidity Security Auditor

A powerful CLI tool that performs static analysis on Solidity smart contracts to detect common security vulnerabilities. Built on real AST parsing with **@solidity-parser/parser** -- not regex hacks.

**Built by SPECTR.**

---

## Features

- **AST-based analysis** -- parses Solidity into a full abstract syntax tree for accurate pattern matching
- **4 specialized analyzers** covering the most exploited vulnerability classes in DeFi
- **Professional reports** in console (colored), JSON, and Markdown formats
- **CI-friendly** -- exits with code 1 when critical/high findings are detected
- **Extensible** -- add custom analyzers with a simple `analyze(ast, source)` interface

## Vulnerability Categories

| Analyzer | Detects | Default Severity |
|----------|---------|-----------------|
| **Reentrancy** | External calls before state changes, missing `nonReentrant` guards, raw `.call{value:}` usage | Critical / High |
| **Access Control** | Missing `onlyOwner` on sensitive functions, unrestricted `selfdestruct`, missing zero-address checks on ownership transfers | Critical / High |
| **Flash Loan** | Spot price oracle manipulation, `balanceOf`-based pricing, unvalidated flash loan callbacks | High |
| **Common** | Unchecked ERC20 returns, `tx.origin` auth, floating pragma, integer overflow (pre-0.8), `block.timestamp` dependency, uninitialized storage pointers | Varies |

## Install

```bash
npm install -g @spectr/solidity-security-auditor
```

Or use locally in a project:

```bash
npm install --save-dev @spectr/solidity-security-auditor
```

## Usage

### Scan a file

```bash
spectr-audit scan contracts/MyToken.sol
```

### Scan a directory

```bash
spectr-audit scan contracts/
```

### Filter by severity

```bash
spectr-audit scan contracts/ --severity high
```

### Verbose output with recommendations

```bash
spectr-audit scan contracts/ --severity medium --verbose
```

### Generate a JSON report

```bash
spectr-audit report contracts/ --output audit-report.json
```

### Generate a Markdown report

```bash
spectr-audit report contracts/ --output audit-report.md --format markdown
```

### Run specific analyzers only

```bash
spectr-audit scan contracts/ --analyzers reentrancy,access-control
```

## Programmatic API

```js
const { audit, formatConsole, formatJSON } = require('@spectr/solidity-security-auditor');

const source = `
  pragma solidity ^0.8.0;
  contract Example {
    function withdraw() public {
      (bool s,) = msg.sender.call{value: 100}("");
      balances[msg.sender] = 0;
    }
  }
`;

const findings = audit(source, {
  file: 'Example.sol',
  severity: 'medium', // minimum severity
});

console.log(formatConsole(findings, { verbose: true }));
// or
console.log(formatJSON(findings));
```

## Example Output

```
   _____ ____  _______________
  / ___// __ \/ ____/ ____/_  __/__
  \__ \/ /_/ / __/ / /    / / / __/
 ___/ / ____/ /___/ /___ / / / /
/____/_/   /_____/\____//_/ /_/

  Solidity Smart Contract Security Auditor v1.0.0
  Built by SPECTR

  Scanning 1 file(s)...

   CRITICAL   HIGH   MEDIUM   LOW
      3         5       2       2
  Total: 12 finding(s)

  [!!!] Potential Reentrancy Vulnerability
     ID: REENTRANCY-001    Severity: CRITICAL
     File: contracts/Vault.sol:47
     Description:
       External call at line 47 (.call) is followed by a state
       change to 'balances' at line 50...
```

## CI Integration

Add to your CI pipeline to block deployments with critical issues:

```yaml
# GitHub Actions
- name: Security Audit
  run: npx spectr-audit scan contracts/ --severity high
```

The process exits with code **1** if any critical or high severity findings are detected.

## License

MIT

---

*Built by SPECTR. Securing the decentralized future.*
