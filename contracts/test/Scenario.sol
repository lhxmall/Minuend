// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import "../src/SourceVault.sol";

contract TestToken {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    address immutable owner = msg.sender;
    address public approved;
    constructor() { balanceOf[owner] = 10_000_000; }
    function approve(address vault) external { require(msg.sender == owner); approved = vault; }
    function transferFrom(address from, address to, uint256 n) external returns (bool) {
        require(from == owner && msg.sender == approved);
        balanceOf[from] -= n;
        balanceOf[to] += n;
        return true;
    }
    function transfer(address to, uint256 n) external returns (bool) {
        balanceOf[msg.sender] -= n;
        balanceOf[to] += n;
        return true;
    }
}

contract Scenario {
    fallback() external {
        TestToken t = new TestToken();
        SourceVault v = new SourceVault(IUSDC(address(t)));
        t.approve(address(v));
        uint64 first = abi.decode(msg.data, (uint64));
        v.reserve("one", first);
        v.reserve("two", 10_000_000 - first);
        require(t.balanceOf(address(this)) == 0 && v.totalLocked() == 10_000_000);
        try v.reserve("three", 1) { revert(); } catch {}
        require(!v.used(address(this), "three"));
        v.cancelUnsent("one");
        require(t.balanceOf(address(this)) == first);
        require(v.locked(address(this)) == 10_000_000 - first);
        try v.reserve("one", 1) { revert(); } catch {}
        v.cancelUnsent("two");
        require(v.totalLocked() == 0 && t.balanceOf(address(this)) == 10_000_000);
    }
}
