// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {Test} from "forge-std/Test.sol";
import {StdUtils} from "forge-std/StdUtils.sol";
import {HashChainWallet} from "../../contracts/HashChainWallet.sol";
import {ChainSigner} from "./ChainSigner.sol";

/// @dev Drives one wallet as its owner and as everyone else. The owner follows the rules: one
///      key per nonce, top of the chain first, the last key on a rotation. Everyone else holds
///      what the owner's transactions have published, and tries to use it.
contract WalletHandler is ChainSigner, StdUtils {
    uint256 private constant LENGTH = 6;

    HashChainWallet public immutable wallet;
    address public immutable sink = address(uint160(uint256(keccak256("sink"))));
    address public immutable thief = address(uint160(uint256(keccak256("thief"))));

    /// @dev The chain in use, and the wallet nonce at which it took over.
    uint256[] private keys;
    uint256 private chainOffset;
    uint256 private chainsBuilt;

    // What the wallet must look like if only the owner has moved it.
    uint256 public expectedNonce;
    address public expectedTip;
    uint256 public paidOut;
    uint256 public rotations;
    /// @dev Calls the wallet accepted that the owner did not sign. Must stay zero.
    uint256 public forgeriesAccepted;

    /// @dev A signature the wallet has accepted, kept to be replayed.
    struct Spent {
        uint256 value;
        uint256 minGas;
        Signed sig;
    }

    Spent[] private history;

    constructor() {
        keys = _freshChain();
        expectedTip = vm.addr(keys[LENGTH]);
        wallet = new HashChainWallet(expectedTip);
    }

    // -------------------------------------------------------------------- owner

    /// @dev The owner pays `sink`, with an execute or a batch, or rotates when one key is left.
    function ownerActs(uint256 amount, bool asBatch, uint256 minGas) external {
        uint256 index = _signingIndex();
        if (index == 0) {
            _rotate();
            return;
        }
        amount = bound(amount, 0, address(wallet).balance / 4);
        // A floor the handler's own gas always clears.
        minGas = bound(minGas, 0, 100_000);
        uint256 deadline = block.timestamp + 1 hours;

        if (asBatch) {
            HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](2);
            calls[0] = HashChainWallet.Call(sink, amount, "");
            calls[1] = HashChainWallet.Call(sink, 0, hex"00");
            Signed memory sig = signDigest(
                keys[index],
                batchDigest(address(wallet), calls, minGas, expectedNonce, deadline),
                deadline
            );
            wallet.executeBatch(calls, minGas, deadline, sig.v, sig.r, sig.s);
        } else {
            Signed memory sig = signDigest(
                keys[index],
                executeDigest(address(wallet), sink, amount, "", minGas, expectedNonce, deadline),
                deadline
            );
            wallet.execute(sink, amount, "", minGas, deadline, sig.v, sig.r, sig.s);
            history.push(Spent(amount, minGas, sig));
        }

        paidOut += amount;
        expectedNonce += 1;
        expectedTip = vm.addr(keys[index]);
    }

    function timePasses(uint256 secs) external {
        vm.warp(block.timestamp + bound(secs, 1, 7 days));
    }

    // ------------------------------------------------------------ everyone else

    /// @dev Signs with a key the chain has made public: the tip's own key, which a pending
    ///      transaction reveals, or any key above it.
    function thiefSignsWithAPublishedKey(uint256 pick, uint256 kind) external {
        uint256 index = bound(pick, _signingIndex() + 1, LENGTH);
        _forge(keys[index], kind);
    }

    function thiefSignsWithAnyKey(uint256 key, uint256 kind) external {
        key = bound(key, 1, N - 1);
        if (key == keys[_signingIndex()]) return;
        _forge(key, kind);
    }

    function thiefReplays(uint256 pick) external {
        if (history.length == 0) return;
        Spent memory spent = history[bound(pick, 0, history.length - 1)];
        Signed memory sig = spent.sig;
        try wallet.execute(sink, spent.value, "", spent.minGas, sig.deadline, sig.v, sig.r, sig.s) {
            forgeriesAccepted += 1;
        } catch {}
    }

    /// @dev Takes a signature the owner has broadcast and submits its malleable twin.
    function thiefMalleates(uint256 amount) external {
        amount = bound(amount, 0, address(wallet).balance);
        uint256 deadline = block.timestamp + 1 hours;
        Signed memory sig = signDigest(
            keys[_signingIndex()],
            executeDigest(address(wallet), sink, amount, "", 0, expectedNonce, deadline),
            deadline
        );
        uint8 flippedV = sig.v == 27 ? 28 : 27;
        try wallet.execute(sink, amount, "", 0, deadline, flippedV, sig.r, bytes32(N - uint256(sig.s))) {
            forgeriesAccepted += 1;
        } catch {}
    }

    // ------------------------------------------------------------------ private

    /// @dev Index of the one key the wallet accepts now.
    function _signingIndex() private view returns (uint256) {
        return LENGTH - 1 - (expectedNonce - chainOffset);
    }

    function _freshChain() private returns (uint256[] memory) {
        chainsBuilt += 1;
        return buildChain(uint256(keccak256(abi.encode("invariant chain", chainsBuilt))) % N, LENGTH);
    }

    function _rotate() private {
        uint256[] memory next = _freshChain();
        address newTip = vm.addr(next[LENGTH]);
        uint256 deadline = block.timestamp + 1 hours;
        Signed memory sig = signDigest(
            keys[0],
            rotateDigest(address(wallet), newTip, expectedNonce, deadline),
            deadline
        );
        wallet.rotateTip(newTip, deadline, sig.v, sig.r, sig.s);

        keys = next;
        expectedNonce += 1;
        chainOffset = expectedNonce;
        expectedTip = newTip;
        rotations += 1;
    }

    /// @dev One attempt to move the wallet with `key`: drain it, drain it in a batch, or take it over.
    function _forge(uint256 key, uint256 kind) private {
        uint256 deadline = block.timestamp + 1 hours;
        uint256 balance = address(wallet).balance;
        kind = kind % 3;

        if (kind == 0) {
            Signed memory sig = signDigest(
                key,
                executeDigest(address(wallet), thief, balance, "", 0, expectedNonce, deadline),
                deadline
            );
            try wallet.execute(thief, balance, "", 0, deadline, sig.v, sig.r, sig.s) {
                forgeriesAccepted += 1;
            } catch {}
        } else if (kind == 1) {
            HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](1);
            calls[0] = HashChainWallet.Call(thief, balance, "");
            Signed memory sig = signDigest(
                key,
                batchDigest(address(wallet), calls, 0, expectedNonce, deadline),
                deadline
            );
            try wallet.executeBatch(calls, 0, deadline, sig.v, sig.r, sig.s) {
                forgeriesAccepted += 1;
            } catch {}
        } else {
            Signed memory sig = signDigest(
                key,
                rotateDigest(address(wallet), thief, expectedNonce, deadline),
                deadline
            );
            try wallet.rotateTip(thief, deadline, sig.v, sig.r, sig.s) {
                forgeriesAccepted += 1;
            } catch {}
        }
    }
}

contract HashChainWalletInvariantTest is Test {
    uint256 private constant FUNDS = 100 ether;

    WalletHandler private handler;
    HashChainWallet private wallet;

    function setUp() public {
        vm.warp(1_800_000_000);
        handler = new WalletHandler();
        wallet = handler.wallet();
        vm.deal(address(wallet), FUNDS);

        bytes4[] memory selectors = new bytes4[](6);
        selectors[0] = WalletHandler.ownerActs.selector;
        selectors[1] = WalletHandler.timePasses.selector;
        selectors[2] = WalletHandler.thiefSignsWithAPublishedKey.selector;
        selectors[3] = WalletHandler.thiefSignsWithAnyKey.selector;
        selectors[4] = WalletHandler.thiefReplays.selector;
        selectors[5] = WalletHandler.thiefMalleates.selector;
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev Nothing but the owner's signatures moves the tip, the nonce or the funds.
    function invariant_OnlyTheOwnerMovesTheWallet() public view {
        assertEq(handler.forgeriesAccepted(), 0);
        assertEq(wallet.nonce(), handler.expectedNonce());
        assertEq(wallet.currentTip(), handler.expectedTip());
    }

    /// @dev Every wei that left the wallet went where the owner sent it.
    function invariant_FundsOnlyGoWhereTheOwnerSentThem() public view {
        assertEq(address(wallet).balance, FUNDS - handler.paidOut());
        assertEq(handler.sink().balance, handler.paidOut());
        assertEq(handler.thief().balance, 0);
    }
}
