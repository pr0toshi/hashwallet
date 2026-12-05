// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {Test} from "forge-std/Test.sol";
import {HashChainWallet} from "../../contracts/HashChainWallet.sol";
import {MockERC20, MockERC721, MockERC1155} from "../../contracts/mocks/MockTokens.sol";
import {MockTarget, MockNoReceive} from "../../contracts/mocks/MockTarget.sol";
import {ChainSigner} from "./ChainSigner.sol";

contract HashChainWalletTest is Test, ChainSigner {
    uint256 private constant LENGTH = 8;
    uint256 private constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    address private constant ECRECOVER = address(1);

    HashChainWallet private wallet;
    MockTarget private target;
    uint256[] private keys;
    address private recipient;

    function setUp() public {
        vm.warp(1_800_000_000);
        keys = buildChain(uint256(keccak256("hash chain test seed")) % N, LENGTH);
        wallet = new HashChainWallet(vm.addr(keys[LENGTH]));
        target = new MockTarget();
        recipient = makeAddr("recipient");
        vm.deal(address(wallet), 100 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// @dev The one key the wallet accepts at its current nonce, before any rotation.
    function _nextKey() private view returns (uint256) {
        return keys[LENGTH - 1 - wallet.nonce()];
    }

    function _signExecute(
        uint256 key,
        address to,
        uint256 value,
        bytes memory data
    ) private view returns (Signed memory) {
        return _signExecute(key, to, value, data, 0);
    }

    function _signExecute(
        uint256 key,
        address to,
        uint256 value,
        bytes memory data,
        uint256 minGas
    ) private view returns (Signed memory) {
        uint256 deadline = block.timestamp + 1 hours;
        return
            signDigest(
                key,
                executeDigest(address(wallet), to, value, data, minGas, wallet.nonce(), deadline),
                deadline
            );
    }

    function _signBatch(uint256 key, HashChainWallet.Call[] memory calls) private view returns (Signed memory) {
        return _signBatch(key, calls, 0);
    }

    function _signBatch(
        uint256 key,
        HashChainWallet.Call[] memory calls,
        uint256 minGas
    ) private view returns (Signed memory) {
        uint256 deadline = block.timestamp + 1 hours;
        return signDigest(key, batchDigest(address(wallet), calls, minGas, wallet.nonce(), deadline), deadline);
    }

    function _signRotate(uint256 key, address newTip) private view returns (Signed memory) {
        uint256 deadline = block.timestamp + 1 hours;
        return signDigest(key, rotateDigest(address(wallet), newTip, wallet.nonce(), deadline), deadline);
    }

    /// @dev Signs with the right key and runs the call.
    function _spend(address to, uint256 value, bytes memory data) private returns (bytes memory) {
        Signed memory sig = _signExecute(_nextKey(), to, value, data);
        return wallet.execute(to, value, data, 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function _echo(bytes memory payload) private pure returns (bytes memory) {
        return abi.encodeCall(MockTarget.echo, (payload));
    }

    // ------------------------------------------------------------ deriveAddress

    function testFuzz_DeriveAddress_IsTheAddressOfTheKey(uint256 pk) public view {
        vm.assume(pk % N != 0);
        assertEq(wallet.deriveAddress(pk), vm.addr(pk % N));
    }

    function test_DeriveAddress_KnownKeys() public view {
        assertEq(wallet.deriveAddress(1), 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf);
        assertEq(wallet.deriveAddress(2), 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF);
        assertEq(wallet.deriveAddress(N - 1), vm.addr(N - 1));
        // Keys are taken modulo N.
        assertEq(wallet.deriveAddress(N + 1), wallet.deriveAddress(1));
        assertEq(wallet.deriveAddress(type(uint256).max), vm.addr(type(uint256).max % N));
        // Key 1 hands ecrecover a low s and key 2 a high one: the constructor's two checks.
        assertLe(mulmod(1, GX, N), HALF_N);
        assertGt(mulmod(2, GX, N), HALF_N);
    }

    function test_DeriveAddress_RejectsAZeroKey() public {
        vm.expectRevert(HashChainWallet.ZeroPrivateKey.selector);
        wallet.deriveAddress(0);
        vm.expectRevert(HashChainWallet.ZeroPrivateKey.selector);
        wallet.deriveAddress(N);
    }

    // -------------------------------------------------------------- constructor

    function test_Constructor_StartsAtTheTipWithNonceZero() public view {
        assertEq(wallet.currentTip(), vm.addr(keys[LENGTH]));
        assertEq(wallet.nonce(), 0);
    }

    function test_Constructor_RejectsAZeroTip() public {
        vm.expectRevert(HashChainWallet.ZeroAddress.selector);
        new HashChainWallet(address(0));
    }

    function test_Constructor_RejectsANetworkWhoseEcrecoverFails() public {
        // A precompile that recovers nothing.
        vm.mockCall(ECRECOVER, bytes(""), abi.encode(address(0)));
        vm.expectRevert(HashChainWallet.UnsupportedEcrecover.selector);
        new HashChainWallet(address(0xBEEF));
    }

    function test_Constructor_RejectsANetworkWhoseEcrecoverWantsLowS() public {
        // A precompile that works, except that it refuses the high s that key 2 produces.
        bytes memory highS = abi.encode(bytes32(0), uint256(27), GX, mulmod(2, GX, N));
        vm.mockCall(ECRECOVER, highS, abi.encode(address(0)));
        vm.expectRevert(HashChainWallet.UnsupportedEcrecover.selector);
        new HashChainWallet(address(0xBEEF));
    }

    function test_Storage_TipAndNonceShareSlotZero() public {
        _spend(recipient, 1, "");
        _spend(recipient, 1, "");
        bytes32 packed = bytes32((uint256(2) << 160) | uint160(vm.addr(keys[LENGTH - 2])));
        assertEq(vm.load(address(wallet), bytes32(uint256(0))), packed);
        assertEq(vm.load(address(wallet), bytes32(uint256(1))), bytes32(0));
    }

    // ------------------------------------------------------------------ execute

    function test_Execute_SendsEtherAndMovesTheTipToTheSigner() public {
        Signed memory sig = _signExecute(keys[LENGTH - 1], recipient, 1 ether, "");
        address signer = vm.addr(keys[LENGTH - 1]);

        vm.expectEmit(address(wallet));
        emit HashChainWallet.Executed(recipient, 1 ether, 0, signer);
        // Relayed by a stranger: the caller has no say.
        vm.prank(makeAddr("relayer"));
        wallet.execute(recipient, 1 ether, "", 0, sig.deadline, sig.v, sig.r, sig.s);

        assertEq(recipient.balance, 1 ether);
        assertEq(address(wallet).balance, 99 ether);
        assertEq(wallet.currentTip(), signer);
        assertEq(wallet.nonce(), 1);
    }

    function test_Execute_CallsAsTheWalletAndReturnsTheResult() public {
        bytes memory result = _spend(address(target), 3, _echo(hex"c0ffee"));
        assertEq(abi.decode(result, (bytes)), hex"c0ffee");
        assertEq(target.lastSender(), address(wallet));
        assertEq(target.lastValue(), 3);
    }

    function testFuzz_Execute_WalksTheWholeChain(uint256 seed, uint256 length) public {
        seed = bound(seed, 1, N - 1);
        length = bound(length, 1, 12);
        uint256[] memory chain = buildChain(seed, length);
        HashChainWallet fresh = new HashChainWallet(vm.addr(chain[length]));
        vm.deal(address(fresh), 1 ether);

        uint256 deadline = block.timestamp + 1 hours;
        for (uint256 nonce = 0; nonce < length; ++nonce) {
            uint256 key = chain[length - 1 - nonce];
            Signed memory sig = signDigest(
                key,
                executeDigest(address(fresh), recipient, 1, "", 0, nonce, deadline),
                deadline
            );
            fresh.execute(recipient, 1, "", 0, deadline, sig.v, sig.r, sig.s);
            assertEq(fresh.currentTip(), vm.addr(key));
            assertEq(fresh.nonce(), nonce + 1);
        }
        assertEq(recipient.balance, length);

        // The tip is addr[0] now. No key of the chain is left to sign, the seed included.
        for (uint256 i = 0; i <= length; ++i) {
            Signed memory sig = signDigest(
                chain[i],
                executeDigest(address(fresh), recipient, 1, "", 0, length, deadline),
                deadline
            );
            vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
            fresh.execute(recipient, 1, "", 0, deadline, sig.v, sig.r, sig.s);
        }
    }

    function testFuzz_Execute_RejectsEveryChainKeyButTheOneBelowTheTip(uint256 spent, uint256 index) public {
        spent = bound(spent, 0, LENGTH - 1);
        index = bound(index, 0, LENGTH);
        for (uint256 i = 0; i < spent; ++i) _spend(recipient, 1, "");
        vm.assume(index != LENGTH - 1 - spent);

        // Keys above the tip are public by now. Keys further down are the owner's, used early.
        Signed memory sig = _signExecute(keys[index], recipient, 1 ether, "");
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1 ether, "", 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function testFuzz_Execute_RejectsAStranger(uint256 key) public {
        key = bound(key, 1, N - 1);
        vm.assume(key != keys[LENGTH - 1]);
        Signed memory sig = _signExecute(key, recipient, 1 ether, "");
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1 ether, "", 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function testFuzz_Execute_SignatureCoversEveryField(
        address to,
        uint256 value,
        bytes memory data,
        uint256 minGas,
        uint256 field
    ) public {
        vm.assume(to != address(wallet));
        Signed memory sig = _signExecute(_nextKey(), to, value, data, minGas);

        address otherTo = to;
        uint256 otherValue = value;
        bytes memory otherData = data;
        uint256 otherMinGas = minGas;
        uint256 otherDeadline = sig.deadline;
        field = bound(field, 0, 4);
        if (field == 0) {
            otherTo = address(uint160(to) ^ 1);
            vm.assume(otherTo != address(wallet));
        } else if (field == 1) {
            otherValue = value ^ 1;
        } else if (field == 2) {
            otherData = bytes.concat(data, hex"00");
        } else if (field == 3) {
            otherMinGas = minGas ^ 1;
        } else {
            otherDeadline = sig.deadline + 1;
        }

        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(otherTo, otherValue, otherData, otherMinGas, otherDeadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);
    }

    function test_Execute_RejectsAReplay() public {
        Signed memory sig = _signExecute(_nextKey(), recipient, 1, "");
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Execute_RejectsASignatureForAnotherWallet() public {
        // A second wallet on the same chain of keys: the domain keeps their signatures apart.
        HashChainWallet twin = new HashChainWallet(vm.addr(keys[LENGTH]));
        vm.deal(address(twin), 1 ether);
        Signed memory sig = _signExecute(_nextKey(), recipient, 1, "");
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        twin.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Execute_RejectsMalformedAndMalleatedSignatures() public {
        Signed memory sig = _signExecute(_nextKey(), recipient, 1, "");
        assertLe(uint256(sig.s), HALF_N);

        // (v', N - s) is the other valid signature for the same message and key.
        uint8 flippedV = sig.v == 27 ? 28 : 27;
        bytes32 highS = bytes32(N - uint256(sig.s));
        vm.expectRevert(HashChainWallet.InvalidSignature.selector);
        wallet.execute(recipient, 1, "", 0, sig.deadline, flippedV, sig.r, highS);

        uint8[4] memory badV = [0, 1, 26, 29];
        for (uint256 i = 0; i < badV.length; ++i) {
            vm.expectRevert(HashChainWallet.InvalidSignature.selector);
            wallet.execute(recipient, 1, "", 0, sig.deadline, badV[i], sig.r, sig.s);
        }

        vm.expectRevert(HashChainWallet.InvalidSignature.selector);
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, bytes32(0), sig.s);
        vm.expectRevert(HashChainWallet.InvalidSignature.selector);
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, bytes32(0));

        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 1);
    }

    function test_Execute_DeadlineIsTheLastValidSecond() public {
        Signed memory sig = _signExecute(_nextKey(), recipient, 1, "");

        vm.warp(sig.deadline + 1);
        vm.expectRevert(HashChainWallet.ExpiredDeadline.selector);
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);

        vm.warp(sig.deadline);
        wallet.execute(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 1);
    }

    function test_Execute_AFailedCallSpendsNothing() public {
        bytes memory data = abi.encodeCall(MockTarget.failWithError, (7));
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data);

        bytes memory reason = abi.encodeWithSelector(MockTarget.Refused.selector, 7);
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, reason));
        wallet.execute(address(target), 0, data, 0, sig.deadline, sig.v, sig.r, sig.s);

        assertEq(wallet.nonce(), 0);
        assertEq(wallet.currentTip(), vm.addr(keys[LENGTH]));
        // The key is unspent: it signs the call that replaces the failed one.
        _spend(recipient, 1, "");
        assertEq(wallet.nonce(), 1);
    }

    function test_Execute_CarriesARevertMessage() public {
        bytes memory data = abi.encodeCall(MockTarget.failWithMessage, ("no"));
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data);
        bytes memory reason = abi.encodeWithSignature("Error(string)", "no");
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, reason));
        wallet.execute(address(target), 0, data, 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Execute_FailsWhenTheWalletCannotPay() public {
        Signed memory sig = _signExecute(_nextKey(), recipient, 101 ether, "");
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, bytes("")));
        wallet.execute(recipient, 101 ether, "", 0, sig.deadline, sig.v, sig.r, sig.s);

        MockNoReceive refuser = new MockNoReceive();
        sig = _signExecute(_nextKey(), address(refuser), 1, "");
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, bytes("")));
        wallet.execute(address(refuser), 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);
    }

    function test_Execute_ARelayerCannotBurnAKeyBySendingTooLittleGas() public {
        bytes memory data = abi.encodeCall(MockTarget.burnGas, ());
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data);
        // The call runs out of gas. The wallet reverts with it rather than recording a failure.
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, bytes("")));
        wallet.execute{gas: 300_000}(address(target), 0, data, 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);
    }

    function test_Execute_MinGasIsAFloorUnderTheCall() public {
        Signed memory sig = _signExecute(_nextKey(), recipient, 1, "", 200_000);

        // Plenty for a transfer, but less than the owner asked for: nothing is spent.
        vm.expectRevert(HashChainWallet.InsufficientGas.selector);
        wallet.execute{gas: 150_000}(recipient, 1, "", 200_000, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);
        assertEq(recipient.balance, 0);

        // The floor is part of what was signed. A relayer cannot lower it.
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute{gas: 150_000}(recipient, 1, "", 0, sig.deadline, sig.v, sig.r, sig.s);

        wallet.execute{gas: 300_000}(recipient, 1, "", 200_000, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 1);
        assertEq(recipient.balance, 1);
    }

    /// @dev A call to a target that does its work in an inner call and settles for less when
    ///      that call fails, with the gas the work takes and a floor that leaves room for it:
    ///      two levels of the 63/64 rule and the cost of the calls themselves.
    function _workOrGiveUp() private view returns (bytes memory data, uint256 workGas, uint256 floor) {
        uint256 rounds = 2000;
        data = abi.encodeCall(MockTarget.workOrGiveUp, (rounds));
        uint256 before = gasleft();
        target.work(rounds);
        workGas = before - gasleft();
        floor = workGas + workGas / 16 + 10_000;
    }

    function test_Limit_WithoutAFloorARelayerCanStarveTheCallIntoItsFallbackPath() public {
        (bytes memory data, uint256 workGas, ) = _workOrGiveUp();
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data);

        // The relayer sends just too little for the work. The inner call runs out of gas, the
        // target carries on, and the wallet has run a call that did not do what the owner wanted.
        bytes memory result = wallet.execute{gas: workGas}(
            address(target),
            0,
            data,
            0,
            sig.deadline,
            sig.v,
            sig.r,
            sig.s
        );
        assertFalse(abi.decode(result, (bool)));
        assertEq(wallet.nonce(), 1);
    }

    function test_Execute_MinGasStopsARelayerStarvingTheCall() public {
        (bytes memory data, uint256 workGas, uint256 floor) = _workOrGiveUp();
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data, floor);

        // The gas that starved the call in the test above.
        vm.expectRevert(HashChainWallet.InsufficientGas.selector);
        wallet.execute{gas: workGas}(address(target), 0, data, floor, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);

        // Barely enough to clear the floor is enough for the work.
        bytes memory result = wallet.execute{gas: floor + 30_000}(
            address(target),
            0,
            data,
            floor,
            sig.deadline,
            sig.v,
            sig.r,
            sig.s
        );
        assertTrue(abi.decode(result, (bool)));
        assertEq(wallet.nonce(), 1);
    }

    function testFuzz_Execute_NoGasStarvesAFlooredCall(uint256 gasGiven) public {
        (bytes memory data, , uint256 floor) = _workOrGiveUp();
        Signed memory sig = _signExecute(_nextKey(), address(target), 0, data, floor);
        gasGiven = bound(gasGiven, 30_000, 4 * floor);

        // Whatever gas the relayer picks, the call either does its work or does not happen.
        try wallet.execute{gas: gasGiven}(address(target), 0, data, floor, sig.deadline, sig.v, sig.r, sig.s) returns (
            bytes memory result
        ) {
            assertTrue(abi.decode(result, (bool)));
            assertEq(wallet.nonce(), 1);
        } catch {
            assertEq(wallet.nonce(), 0);
        }
    }

    function test_Execute_RejectsACallToTheWalletItself() public {
        Signed memory sig = _signExecute(_nextKey(), address(wallet), 0, "");
        vm.expectRevert(HashChainWallet.SelfCall.selector);
        wallet.execute(address(wallet), 0, "", 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Execute_ACalleeCannotSpendASecondSignatureForTheSameNonce() public {
        // Two messages from the same key for nonce 0. The first calls a contract that relays
        // the second back into the wallet while the first is still running.
        Signed memory inner = _signExecute(_nextKey(), recipient, 50 ether, "");
        bytes memory innerCall = abi.encodeCall(
            HashChainWallet.execute,
            (recipient, 50 ether, "", 0, inner.deadline, inner.v, inner.r, inner.s)
        );
        bytes memory data = abi.encodeCall(MockTarget.reenter, (address(wallet), innerCall));
        Signed memory outer = _signExecute(_nextKey(), address(target), 0, data);

        bytes memory reason = abi.encodeWithSelector(HashChainWallet.InvalidChainLink.selector);
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.CallFailed.selector, reason));
        wallet.execute(address(target), 0, data, 0, outer.deadline, outer.v, outer.r, outer.s);
        assertEq(recipient.balance, 0);
    }

    // ------------------------------------------------------------- executeBatch

    function test_Batch_RunsTheCallsInOrderForOneKey() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](3);
        calls[0] = HashChainWallet.Call(address(target), 0, _echo(hex"01"));
        calls[1] = HashChainWallet.Call(recipient, 2 ether, "");
        calls[2] = HashChainWallet.Call(address(target), 5, _echo(hex"0203"));
        Signed memory sig = _signBatch(_nextKey(), calls);
        address signer = vm.addr(_nextKey());

        vm.expectEmit(address(wallet));
        emit HashChainWallet.BatchExecuted(0, 3, signer);
        bytes[] memory results = wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);

        assertEq(results.length, 3);
        assertEq(abi.decode(results[0], (bytes)), hex"01");
        assertEq(results[1], "");
        assertEq(abi.decode(results[2], (bytes)), hex"0203");
        assertEq(target.calls(), 2);
        assertEq(target.lastValue(), 5);
        assertEq(recipient.balance, 2 ether);
        // Three calls, one step down the chain.
        assertEq(wallet.currentTip(), signer);
        assertEq(wallet.nonce(), 1);
    }

    function testFuzz_Batch_AcceptsTheEip712HashOfAnyCalls(uint256 count, bytes memory payload, uint256 value) public {
        count = bound(count, 1, 6);
        value = bound(value, 0, 1 ether);
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](count);
        for (uint256 i = 0; i < count; ++i) {
            // Every other call is a plain transfer with no data, the rest carry a growing payload.
            calls[i] =
                i % 2 == 0
                    ? HashChainWallet.Call(address(target), value + i, _echo(bytes.concat(payload, bytes1(uint8(i)))))
                    : HashChainWallet.Call(recipient, value, "");
        }
        Signed memory sig = _signBatch(_nextKey(), calls);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 1);
        assertEq(target.calls(), (count + 1) / 2);
    }

    function test_Batch_IsAllOrNothing() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](2);
        calls[0] = HashChainWallet.Call(recipient, 1 ether, "");
        calls[1] = HashChainWallet.Call(address(target), 0, abi.encodeCall(MockTarget.failWithError, (9)));
        Signed memory sig = _signBatch(_nextKey(), calls);

        bytes memory reason = abi.encodeWithSelector(MockTarget.Refused.selector, 9);
        vm.expectRevert(abi.encodeWithSelector(HashChainWallet.BatchCallFailed.selector, 1, reason));
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);

        assertEq(recipient.balance, 0);
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.currentTip(), vm.addr(keys[LENGTH]));
    }

    function test_Batch_RejectsAnEmptyBatch() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](0);
        Signed memory sig = _signBatch(_nextKey(), calls);
        vm.expectRevert(HashChainWallet.EmptyBatch.selector);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Batch_RejectsACallToTheWalletItself() public {
        // The natural mistake: a payment and the rotation to the next chain in one batch. The
        // rotation needs a signature of its own, and that signature would publish this key.
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](2);
        calls[0] = HashChainWallet.Call(recipient, 1 ether, "");
        calls[1] = HashChainWallet.Call(address(wallet), 0, "");
        Signed memory sig = _signBatch(_nextKey(), calls);
        vm.expectRevert(HashChainWallet.SelfCall.selector);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(recipient.balance, 0);
        assertEq(wallet.nonce(), 0);
    }

    function test_Batch_SignatureCoversTheCallsTheirOrderAndTheirNumber() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](2);
        calls[0] = HashChainWallet.Call(recipient, 5, "");
        calls[1] = HashChainWallet.Call(address(target), 6, _echo(hex"1234"));
        Signed memory sig = _signBatch(_nextKey(), calls);

        HashChainWallet.Call[] memory swapped = new HashChainWallet.Call[](2);
        (swapped[0], swapped[1]) = (calls[1], calls[0]);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(swapped, 0, sig.deadline, sig.v, sig.r, sig.s);

        HashChainWallet.Call[] memory shorter = new HashChainWallet.Call[](1);
        shorter[0] = calls[0];
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(shorter, 0, sig.deadline, sig.v, sig.r, sig.s);

        HashChainWallet.Call[] memory longer = new HashChainWallet.Call[](3);
        (longer[0], longer[1], longer[2]) = (calls[0], calls[1], calls[0]);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(longer, 0, sig.deadline, sig.v, sig.r, sig.s);

        HashChainWallet.Call[] memory edited = new HashChainWallet.Call[](2);
        edited[0] = calls[0];
        edited[1] = HashChainWallet.Call(address(target), 7, calls[1].data);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(edited, 0, sig.deadline, sig.v, sig.r, sig.s);

        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(calls, 0, sig.deadline + 1, sig.v, sig.r, sig.s);

        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Batch_ABatchOfOneIsNotAnExecute() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](1);
        calls[0] = HashChainWallet.Call(recipient, 5, "");
        Signed memory batch = _signBatch(_nextKey(), calls);
        Signed memory plain = _signExecute(_nextKey(), recipient, 5, "");
        assertEq(batch.deadline, plain.deadline);

        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 5, "", 0, batch.deadline, batch.v, batch.r, batch.s);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(calls, 0, plain.deadline, plain.v, plain.r, plain.s);
    }

    function test_Batch_RejectsExpiredAndMalleatedSignatures() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](1);
        calls[0] = HashChainWallet.Call(recipient, 5, "");
        Signed memory sig = _signBatch(_nextKey(), calls);

        uint8 flippedV = sig.v == 27 ? 28 : 27;
        vm.expectRevert(HashChainWallet.InvalidSignature.selector);
        wallet.executeBatch(calls, 0, sig.deadline, flippedV, sig.r, bytes32(N - uint256(sig.s)));

        vm.warp(sig.deadline + 1);
        vm.expectRevert(HashChainWallet.ExpiredDeadline.selector);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Batch_MinGasIsAFloorUnderAllTheCalls() public {
        HashChainWallet.Call[] memory calls = new HashChainWallet.Call[](2);
        calls[0] = HashChainWallet.Call(recipient, 1, "");
        calls[1] = HashChainWallet.Call(address(target), 0, _echo(hex"01"));
        Signed memory sig = _signBatch(_nextKey(), calls, 400_000);

        vm.expectRevert(HashChainWallet.InsufficientGas.selector);
        wallet.executeBatch{gas: 300_000}(calls, 400_000, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 0);
        assertEq(recipient.balance, 0);

        // The floor is part of what was signed.
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(calls, 0, sig.deadline, sig.v, sig.r, sig.s);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.executeBatch(calls, 400_001, sig.deadline, sig.v, sig.r, sig.s);

        wallet.executeBatch{gas: 600_000}(calls, 400_000, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.nonce(), 1);
        assertEq(recipient.balance, 1);
        assertEq(target.calls(), 1);
    }

    // ---------------------------------------------------------------- rotateTip

    function test_Rotate_MovesTheWalletOntoAFreshChain() public {
        for (uint256 i = 0; i < LENGTH - 1; ++i) _spend(recipient, 1, "");
        // One key left, pk[0]. It signs the rotation.
        uint256[] memory next = buildChain(uint256(keccak256("second chain")) % N, 4);
        address newTip = vm.addr(next[4]);
        address oldTip = wallet.currentTip();
        Signed memory sig = _signRotate(keys[0], newTip);

        vm.expectEmit(address(wallet));
        emit HashChainWallet.TipRotated(oldTip, newTip, uint96(LENGTH - 1));
        wallet.rotateTip(newTip, sig.deadline, sig.v, sig.r, sig.s);
        assertEq(wallet.currentTip(), newTip);
        assertEq(wallet.nonce(), LENGTH);

        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.rotateTip(newTip, sig.deadline, sig.v, sig.r, sig.s);

        // The old chain is finished, its seed included.
        Signed memory stale = _signExecute(keys[0], recipient, 1, "");
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1, "", 0, stale.deadline, stale.v, stale.r, stale.s);

        // The new chain signs from its top key.
        Signed memory fresh = _signExecute(next[3], recipient, 1, "");
        wallet.execute(recipient, 1, "", 0, fresh.deadline, fresh.v, fresh.r, fresh.s);
        assertEq(wallet.currentTip(), vm.addr(next[3]));
        assertEq(wallet.nonce(), LENGTH + 1);
    }

    function test_Rotate_RejectsAZeroTipAStrangerAndAnExecuteSignature() public {
        address newTip = makeAddr("new tip");
        Signed memory sig = _signRotate(_nextKey(), newTip);

        vm.expectRevert(HashChainWallet.ZeroAddress.selector);
        wallet.rotateTip(address(0), sig.deadline, sig.v, sig.r, sig.s);

        // The signature covers the new tip.
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.rotateTip(makeAddr("another tip"), sig.deadline, sig.v, sig.r, sig.s);

        Signed memory stranger = _signRotate(12345, newTip);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.rotateTip(newTip, stranger.deadline, stranger.v, stranger.r, stranger.s);

        Signed memory spend = _signExecute(_nextKey(), newTip, 0, "");
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.rotateTip(newTip, spend.deadline, spend.v, spend.r, spend.s);
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(newTip, 0, "", 0, sig.deadline, sig.v, sig.r, sig.s);

        vm.warp(sig.deadline + 1);
        vm.expectRevert(HashChainWallet.ExpiredDeadline.selector);
        wallet.rotateTip(newTip, sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Rotate_RejectsAMalleatedSignature() public {
        address newTip = makeAddr("new tip");
        Signed memory sig = _signRotate(_nextKey(), newTip);
        uint8 flippedV = sig.v == 27 ? 28 : 27;
        vm.expectRevert(HashChainWallet.InvalidSignature.selector);
        wallet.rotateTip(newTip, sig.deadline, flippedV, sig.r, bytes32(N - uint256(sig.s)));
    }

    // ------------------------------------------------------------ EIP-712 domain

    function test_Domain_IsTheEip712DomainOfThisWalletOnThisNetwork() public view {
        assertEq(wallet.domainSeparator(), domainSeparatorOf(address(wallet)));

        (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        ) = wallet.eip712Domain();
        assertEq(fields, hex"0f");
        assertEq(name, "HashChainWallet");
        assertEq(version, "1");
        assertEq(chainId, block.chainid);
        assertEq(verifyingContract, address(wallet));
        assertEq(salt, bytes32(0));
        assertEq(extensions.length, 0);
    }

    function test_Domain_TypeHashes() public view {
        assertEq(
            wallet.EXECUTE_TYPEHASH(),
            keccak256("Execute(address to,uint256 value,bytes data,uint256 minGas,uint96 nonce,uint256 deadline)")
        );
        assertEq(wallet.CALL_TYPEHASH(), keccak256("Call(address to,uint256 value,bytes data)"));
        assertEq(
            wallet.EXECUTE_BATCH_TYPEHASH(),
            keccak256(
                "ExecuteBatch(Call[] calls,uint256 minGas,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
            )
        );
        assertEq(wallet.ROTATE_TYPEHASH(), keccak256("RotateTip(address newTip,uint96 nonce,uint256 deadline)"));
    }

    function test_Domain_FollowsTheChainIdAfterAFork() public {
        Signed memory before = _signExecute(_nextKey(), recipient, 1, "");
        bytes32 separatorBefore = wallet.domainSeparator();

        vm.chainId(block.chainid + 1);
        assertTrue(wallet.domainSeparator() != separatorBefore);
        assertEq(wallet.domainSeparator(), domainSeparatorOf(address(wallet)));

        // A signature made for the old chain id is not valid on the fork.
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1, "", 0, before.deadline, before.v, before.r, before.s);

        Signed memory onFork = _signExecute(_nextKey(), recipient, 1, "");
        wallet.execute(recipient, 1, "", 0, onFork.deadline, onFork.v, onFork.r, onFork.s);
        assertEq(wallet.nonce(), 1);
    }

    // ---------------------------------------------------------------- receiving

    function test_Receive_TakesPlainEtherAndNothingElse() public {
        vm.deal(address(this), 3 ether);
        // The 2300 gas of a Solidity transfer is enough: receive() does nothing.
        (bool ok, ) = address(wallet).call{value: 1 ether, gas: 2300}("");
        assertTrue(ok);
        assertEq(address(wallet).balance, 101 ether);

        (ok, ) = address(wallet).call{value: 1 ether}(hex"12345678");
        assertFalse(ok);
        (ok, ) = address(wallet).call(hex"12345678");
        assertFalse(ok);
    }

    function test_Receive_TakesErc20AndSendsItOn() public {
        MockERC20 token = new MockERC20();
        token.mint(address(wallet), 1000);
        bytes memory result = _spend(address(token), 0, abi.encodeCall(token.transfer, (recipient, 400)));
        assertTrue(abi.decode(result, (bool)));
        assertEq(token.balanceOf(recipient), 400);
        assertEq(token.balanceOf(address(wallet)), 600);
    }

    function test_Receive_TakesErc721SentSafelyAndSendsItOn() public {
        MockERC721 nft = new MockERC721();
        nft.safeMint(address(wallet), 7);
        address holder = makeAddr("holder");
        nft.safeMint(holder, 8);
        vm.prank(holder);
        nft.safeTransferFrom(holder, address(wallet), 8);
        assertEq(nft.balanceOf(address(wallet)), 2);

        _spend(address(nft), 0, abi.encodeCall(nft.transferFrom, (address(wallet), recipient, 7)));
        assertEq(nft.ownerOf(7), recipient);
    }

    function test_Receive_TakesErc1155SingleAndBatchAndSendsItOn() public {
        MockERC1155 items = new MockERC1155();
        items.mint(address(wallet), 1, 10);
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amounts = new uint256[](2);
        (ids[0], ids[1]) = (2, 3);
        (amounts[0], amounts[1]) = (20, 30);
        items.mintBatch(address(wallet), ids, amounts);
        assertEq(items.balanceOf(address(wallet), 1), 10);
        assertEq(items.balanceOf(address(wallet), 3), 30);

        _spend(address(items), 0, abi.encodeCall(items.safeTransferFrom, (address(wallet), recipient, 2, 5, "")));
        assertEq(items.balanceOf(recipient, 2), 5);
    }

    function testFuzz_SupportsInterface(bytes4 interfaceId) public view {
        bool known =
            interfaceId == 0x01ffc9a7 || // ERC-165
                interfaceId == 0x150b7a02 || // ERC-721 token receiver
                interfaceId == 0x4e2312e0; // ERC-1155 token receiver
        assertEq(wallet.supportsInterface(interfaceId), known);
    }

    function test_SupportsInterface_ReceiverSelectors() public view {
        assertTrue(wallet.supportsInterface(0x01ffc9a7));
        assertTrue(wallet.supportsInterface(wallet.onERC721Received.selector));
        assertTrue(
            wallet.supportsInterface(wallet.onERC1155Received.selector ^ wallet.onERC1155BatchReceived.selector)
        );
        assertFalse(wallet.supportsInterface(0xffffffff));
    }

    // ------------------------------------------------- what the wallet cannot stop

    function test_Limit_TheLastKeyOnAnExecuteLocksTheWallet() public {
        for (uint256 i = 0; i < LENGTH; ++i) _spend(recipient, 1, "");
        assertEq(wallet.currentTip(), vm.addr(keys[0]));

        // Nothing hashes to the seed, so nothing can sign: not even a rotation.
        Signed memory sig = signDigest(
            keys[0],
            rotateDigest(address(wallet), makeAddr("new tip"), LENGTH, block.timestamp + 1),
            block.timestamp + 1
        );
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.rotateTip(makeAddr("new tip"), sig.deadline, sig.v, sig.r, sig.s);
    }

    function test_Limit_SigningTheNextCallEarlyPublishesTheKeyOfThePendingOne() public {
        // The owner signs for nonce 0 and, before that call has landed, for nonce 1.
        Signed memory first = _signExecute(keys[LENGTH - 1], recipient, 1, "");
        uint256 deadline = block.timestamp + 1 hours;
        Signed memory second = signDigest(
            keys[LENGTH - 2],
            executeDigest(address(wallet), recipient, 1, "", 0, 1, deadline),
            deadline
        );

        // Anyone who sees the second signature recovers its signer, and from the signer's address
        // the key that nonce 0 is still waiting for.
        address secondSigner = ecrecover(
            executeDigest(address(wallet), recipient, 1, "", 0, 1, deadline),
            second.v,
            second.r,
            second.s
        );
        uint256 stolen = keyAbove(secondSigner);
        assertEq(stolen, keys[LENGTH - 1]);

        address thief = makeAddr("thief");
        Signed memory theft = _signExecute(stolen, thief, 100 ether, "");
        vm.prank(thief);
        wallet.execute(thief, 100 ether, "", 0, theft.deadline, theft.v, theft.r, theft.s);
        assertEq(thief.balance, 100 ether);

        // The owner's own first call is now a replay of a spent nonce.
        vm.expectRevert(HashChainWallet.InvalidChainLink.selector);
        wallet.execute(recipient, 1, "", 0, first.deadline, first.v, first.r, first.s);
    }

    function test_Limit_ASecondWalletOnTheSameChainIsOpenToAnyone() public {
        HashChainWallet behind = new HashChainWallet(vm.addr(keys[LENGTH]));
        vm.deal(address(behind), 1 ether);

        // Two ordinary spends from the first wallet publish two signer addresses.
        _spend(recipient, 1, "");
        address firstSigner = wallet.currentTip();
        _spend(recipient, 1, "");
        address secondSigner = wallet.currentTip();

        // The second address hashes to the key of the first, and that key opens the wallet that
        // has not moved. No secret is involved.
        uint256 opener = keyAbove(secondSigner);
        assertEq(vm.addr(opener), firstSigner);

        address thief = makeAddr("thief");
        uint256 deadline = block.timestamp + 1 hours;
        Signed memory sig = signDigest(
            opener,
            executeDigest(address(behind), thief, 1 ether, "", 0, 0, deadline),
            deadline
        );
        behind.execute(thief, 1 ether, "", 0, deadline, sig.v, sig.r, sig.s);
        assertEq(thief.balance, 1 ether);
    }
}
