// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {CommonBase} from "forge-std/Base.sol";
import {HashChainWallet} from "../../contracts/HashChainWallet.sol";

/// @dev The key chain and the EIP-712 digests, written from the specification rather than taken
///      from the wallet or from the SDK, so that the three implementations check each other.
abstract contract ChainSigner is CommonBase {
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant HALF_N = N / 2;

    bytes32 private constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address to,uint256 value,bytes data,uint256 minGas,uint96 nonce,uint256 deadline)"
    );
    bytes32 private constant CALL_TYPEHASH = keccak256("Call(address to,uint256 value,bytes data)");
    bytes32 private constant EXECUTE_BATCH_TYPEHASH = keccak256(
        "ExecuteBatch(Call[] calls,uint256 minGas,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
    );
    bytes32 private constant ROTATE_TYPEHASH = keccak256("RotateTip(address newTip,uint96 nonce,uint256 deadline)");

    /// @dev A signature and the deadline it was made for.
    struct Signed {
        uint256 deadline;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    /// @dev `keys[i]` is `pk[i]` for `i` in `0..length`. `keys[length]` is the key of the tip.
    function buildChain(uint256 seed, uint256 length) internal pure returns (uint256[] memory keys) {
        keys = new uint256[](length + 1);
        keys[0] = seed;
        for (uint256 i = 0; i < length; ++i) {
            keys[i + 1] = keyAbove(vm.addr(keys[i]));
        }
    }

    /// @dev What anyone can compute from a published signer address: the key of the address above.
    function keyAbove(address signer) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(signer))) % N;
    }

    function domainSeparatorOf(address wallet) internal view returns (bytes32) {
        return
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("HashChainWallet"), keccak256("1"), block.chainid, wallet));
    }

    function typedDigest(address wallet, bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparatorOf(wallet), structHash));
    }

    function executeDigest(
        address wallet,
        address to,
        uint256 value,
        bytes memory data,
        uint256 minGas,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes32) {
        return
            typedDigest(
                wallet,
                keccak256(abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), minGas, nonce, deadline))
            );
    }

    function batchDigest(
        address wallet,
        HashChainWallet.Call[] memory calls,
        uint256 minGas,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes32) {
        bytes memory callHashes;
        for (uint256 i = 0; i < calls.length; ++i) {
            callHashes = bytes.concat(
                callHashes,
                keccak256(abi.encode(CALL_TYPEHASH, calls[i].to, calls[i].value, keccak256(calls[i].data)))
            );
        }
        return
            typedDigest(
                wallet,
                keccak256(abi.encode(EXECUTE_BATCH_TYPEHASH, keccak256(callHashes), minGas, nonce, deadline))
            );
    }

    function rotateDigest(
        address wallet,
        address newTip,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes32) {
        return typedDigest(wallet, keccak256(abi.encode(ROTATE_TYPEHASH, newTip, nonce, deadline)));
    }

    function signDigest(uint256 key, bytes32 digest, uint256 deadline) internal pure returns (Signed memory sig) {
        sig.deadline = deadline;
        (sig.v, sig.r, sig.s) = vm.sign(key, digest);
    }
}
