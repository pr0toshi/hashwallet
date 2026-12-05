// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @dev Test only. A call target that records how it was called, and can fail or call back.
contract MockTarget {
    error Refused(uint256 code);

    address public lastSender;
    uint256 public lastValue;
    uint256 public calls;

    receive() external payable {}

    /// @dev Records the call and returns `data` unchanged.
    function echo(bytes calldata data) external payable returns (bytes memory) {
        lastSender = msg.sender;
        lastValue = msg.value;
        calls += 1;
        return data;
    }

    function failWithMessage(string calldata message) external pure {
        revert(message);
    }

    function failWithError(uint256 code) external pure {
        revert Refused(code);
    }

    /// @dev Burns all the gas it is given.
    function burnGas() external pure {
        for (;;) {}
    }

    /// @dev Does `rounds` of work in an inner call and carries on if that call fails, the way a
    ///      contract with a fallback path does. Returns whether the work was done.
    function workOrGiveUp(uint256 rounds) external view returns (bool done) {
        try this.work(rounds) {
            done = true;
        } catch {}
    }

    /// @dev Burns gas in proportion to `rounds`.
    function work(uint256 rounds) external pure returns (bytes32 digest) {
        for (uint256 i = 0; i < rounds; ++i) {
            digest = keccak256(abi.encode(digest, i));
        }
    }

    /// @dev Calls back into `wallet` with `data`, reverting with whatever the wallet reverts with.
    function reenter(address wallet, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = wallet.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
        return ret;
    }
}

/// @dev Test only. Refuses plain ETH.
contract MockNoReceive {}
