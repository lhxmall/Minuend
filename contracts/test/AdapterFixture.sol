// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import "./Scenario.sol";
import "../src/LocalExecutionAdapter.sol";

contract AdapterFixture {
    TestToken private token;
    SourceVault private vault;
    LocalExecutionAdapter private adapter;

    function prepare(uint64 amount) external returns (address, bytes32, bytes32) {
        require(address(adapter) == address(0));
        token = new TestToken();
        vault = new SourceVault(IUSDC(address(token)));
        adapter = new LocalExecutionAdapter(IReservationView(address(vault)));
        token.approve(address(vault));
        vault.reserve("active", amount);
        vault.reserve("cancelled", 1);
        vault.reserve("unsigned", 2);
        adapter.authorizeLocal("active", "fixed");
        adapter.authorizeLocal("cancelled", "fixed");
        vault.cancelUnsent("cancelled");
        return (address(adapter), SourceVault.Reserved.selector, LocalExecutionAdapter.Recorded.selector);
    }

    function check(address expected, uint64 requested) external view {
        (bytes32 op, uint64 amount, address winner) = adapter.requests(address(this), "active");
        require(op == "fixed" && amount == requested && winner == expected);
        require(vault.amountOf(address(this), "active") == amount);
        require(vault.totalLocked() == requested + 2 && vault.locked(address(this)) == requested + 2);
        require(token.balanceOf(address(vault)) == requested + 2);
        require(token.balanceOf(address(this)) == 10_000_000 - requested - 2);
        require(token.balanceOf(address(adapter)) == 0);
    }
}
