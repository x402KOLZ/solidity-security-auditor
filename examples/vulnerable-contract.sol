// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * VulnerableVault - A deliberately insecure contract for testing SPECTR auditor.
 * DO NOT deploy this contract. It contains intentional security vulnerabilities.
 */

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IUniswapV2Pair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    mapping(address => bool) public whitelisted;
    uint256 public totalDeposits;
    bool public paused;

    IERC20 public token;
    IUniswapV2Pair public pair;

    // VULNERABILITY: No event declarations for critical state changes

    constructor(address _token, address _pair) {
        owner = msg.sender;
        token = IERC20(_token);
        pair = IUniswapV2Pair(_pair);
    }

    // ─── REENTRANCY VULNERABILITY ────────────────────────────────────
    // External call BEFORE state update (classic reentrancy)
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // BUG: External call before state update
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        // State update AFTER external call - reentrancy!
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
    }

    // Another reentrancy variant
    function withdrawToken(address _token, uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient");

        // BUG: External call on untrusted token before state change
        IERC20(_token).transfer(msg.sender, amount);

        // State updated after external call
        balances[msg.sender] -= amount;
    }

    // ─── ACCESS CONTROL VULNERABILITIES ──────────────────────────────

    // BUG: No access control on mint function
    function mint(address to, uint256 amount) public {
        balances[to] += amount;
        totalDeposits += amount;
    }

    // BUG: No access control on pause
    function pause() external {
        paused = true;
    }

    // BUG: No access control on unpause
    function unpause() external {
        paused = false;
    }

    // BUG: No zero-address check on ownership transfer
    function transferOwnership(address newOwner) public {
        require(msg.sender == owner, "Not owner");
        owner = newOwner;
    }

    // BUG: Unrestricted selfdestruct
    function destroy() public {
        selfdestruct(payable(msg.sender));
    }

    // ─── FLASH LOAN VULNERABILITIES ──────────────────────────────────

    // BUG: Uses spot price from Uniswap pair (flash-loan manipulable)
    function getTokenPrice() public view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return (uint256(reserve1) * 1e18) / uint256(reserve0);
    }

    // BUG: Calculates value using manipulable spot price
    function depositWithPriceCheck(uint256 amount) external {
        uint256 price = getTokenPrice();
        require(price > 0, "Invalid price");

        // BUG: Unchecked ERC20 transfer return value
        token.transferFrom(msg.sender, address(this), amount);

        uint256 value = amount * price / 1e18;
        balances[msg.sender] += value;
        totalDeposits += value;
    }

    // BUG: Flash loan callback without validation
    function executeOperation(
        address[] calldata assets,
        uint256[] calldata amounts,
        uint256[] calldata premiums,
        address initiator,
        bytes calldata params
    ) external returns (bool) {
        // No validation that msg.sender is the lending pool
        // No validation that initiator is this contract

        // Do something with flash-loaned assets
        uint256 totalOwed = amounts[0] + premiums[0];
        token.approve(msg.sender, totalOwed);

        return true;
    }

    // BUG: Price calculated from token balances (manipulable)
    function getValueFromBalances(address tokenA, address tokenB, address pool) public view returns (uint256) {
        uint256 balA = IERC20(tokenA).balanceOf(pool);
        uint256 balB = IERC20(tokenB).balanceOf(pool);
        return (balA * 1e18) / balB;
    }

    // ─── COMMON VULNERABILITIES ──────────────────────────────────────

    // BUG: tx.origin for authentication
    function emergencyWithdraw() public {
        require(tx.origin == owner, "Not owner");
        (bool success, ) = tx.origin.call{value: address(this).balance}("");
        require(success, "Transfer failed");
    }

    // BUG: Block timestamp dependency for randomness
    function pseudoRandom() public view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
    }

    // BUG: Unchecked ERC20 transfer
    function sweepTokens(address _token, address to) public {
        uint256 balance = IERC20(_token).balanceOf(address(this));
        IERC20(_token).transfer(to, balance);
    }

    // Receive ETH
    receive() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    // BUG: Payable fallback without access control
    fallback() external payable {}
}


/**
 * A second contract to test cross-contract analysis.
 */
contract AnotherVulnerableContract {
    address public admin;
    mapping(address => uint256) public stakes;

    // BUG: No zero-address check
    function setAdmin(address _admin) external {
        require(msg.sender == admin, "Not admin");
        admin = _admin;
    }

    // BUG: Missing access control on withdrawal
    function withdrawAll() external {
        uint256 amount = stakes[msg.sender];

        // Reentrancy: call before state update
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);

        stakes[msg.sender] = 0;
    }
}
