// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IUSDC {
    function decimals() external view returns (uint8);
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Offline source custody only. No dispatch, relayer, bridge or settlement authority.
contract SourceVault {
    IUSDC public immutable asset;
    uint256 public totalLocked;
    mapping(address => uint256) public locked;
    mapping(address => mapping(bytes32 => uint64)) public amountOf;
    mapping(address => mapping(bytes32 => bool)) public used;
    bool private busy;

    event Reserved(address indexed owner, bytes32 indexed id, uint64 amountE6);
    event Cancelled(address indexed owner, bytes32 indexed id, uint64 amountE6);

    constructor(IUSDC token) {
        require(token.decimals() == 6, "decimals");
        asset = token;
    }

    modifier exclusive() {
        require(!busy, "busy");
        busy = true;
        _;
        busy = false;
    }

    function reserve(bytes32 id, uint64 amountE6) external exclusive {
        require(id != 0 && amountE6 != 0 && !used[msg.sender][id], "invalid reservation");
        uint256 beforeBalance = asset.balanceOf(address(this));
        used[msg.sender][id] = true;
        amountOf[msg.sender][id] = amountE6;
        locked[msg.sender] += amountE6;
        totalLocked += amountE6;
        require(asset.transferFrom(msg.sender, address(this), amountE6), "pull");
        require(asset.balanceOf(address(this)) == beforeBalance + amountE6, "inexact deposit");
        emit Reserved(msg.sender, id, amountE6);
    }

    // Every lock is unsent in this version. Never enable dispatch under this rule.
    function cancelUnsent(bytes32 id) external exclusive {
        uint64 amount = amountOf[msg.sender][id];
        require(amount != 0, "no lock");
        delete amountOf[msg.sender][id];
        locked[msg.sender] -= amount;
        totalLocked -= amount;
        uint256 beforeBalance = asset.balanceOf(msg.sender);
        require(asset.transfer(msg.sender, amount), "return");
        require(asset.balanceOf(msg.sender) == beforeBalance + amount, "inexact return");
        require(asset.balanceOf(address(this)) >= totalLocked, "insufficient backing");
        emit Cancelled(msg.sender, id, amount);
    }
}
