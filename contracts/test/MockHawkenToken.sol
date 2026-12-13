// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A minimal burnable ERC-20 used only to exercise the registry in
/// tests. Not the production token — just enough surface (balanceOf, approve,
/// allowance, burnFrom) for the hold-to-use gate and the optional burn.
contract MockHawkenToken {
    string public constant name = "Mock HAWKEN";
    string public constant symbol = "mHAWKEN";
    uint8 public constant decimals = 18;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function burnFrom(address account, uint256 amount) external {
        uint256 allowed = allowance[account][msg.sender];
        require(allowed >= amount, "burn exceeds allowance");
        require(balanceOf[account] >= amount, "burn exceeds balance");
        allowance[account][msg.sender] = allowed - amount;
        balanceOf[account] -= amount;
        totalSupply -= amount;
        emit Transfer(account, address(0), amount);
    }
}
