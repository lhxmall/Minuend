// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IReservationView {
    function amountOf(address owner, bytes32 id) external view returns (uint64);
}

/// Offline record of first submission only. Never sends, unlocks or credits assets.
contract LocalExecutionAdapter {
    struct Request {
        bytes32 operation;
        uint64 amountE6;
        address firstSubmitter;
    }

    IReservationView public immutable vault;
    uint256 public immutable sourceChain;
    mapping(address => mapping(bytes32 => Request)) public requests;

    event Recorded(address indexed owner, bytes32 indexed id, address indexed submitter,
                   bytes32 operation, uint64 amountE6);

    constructor(IReservationView source) {
        vault = source;
        sourceChain = block.chainid;
    }

    // Local direct-call fixture only. No delegated signature or arbitrary call.
    function authorizeLocal(bytes32 id, bytes32 operation) external {
        require(block.chainid == sourceChain && operation != 0, "invalid scope");
        Request storage r = requests[msg.sender][id];
        require(r.operation == 0, "already authorized");
        uint64 amount = vault.amountOf(msg.sender, id);
        require(amount != 0, "no reservation");
        r.operation = operation;
        r.amountE6 = amount;
    }

    function record(address owner, bytes32 id, bytes32 operation) external {
        Request storage r = requests[owner][id];
        require(block.chainid == sourceChain && r.operation != 0 && r.operation == operation,
                "not authorized");
        require(r.firstSubmitter == address(0) && msg.sender != address(0), "already recorded");
        require(vault.amountOf(owner, id) == r.amountE6, "inactive reservation");
        r.firstSubmitter = msg.sender;
        emit Recorded(owner, id, msg.sender, operation, r.amountE6);
    }
}
