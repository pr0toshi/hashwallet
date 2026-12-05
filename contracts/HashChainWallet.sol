// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract HashChainWallet {
    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 internal constant SECP256K1_GX =
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    bytes32 private constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant NAME_HASH = keccak256("HashChainWallet");
    bytes32 private constant VERSION_HASH = keccak256("1");

    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address to,uint256 value,bytes data,uint96 nonce,uint256 deadline)"
    );
    bytes32 public constant CALL_TYPEHASH = keccak256("Call(address to,uint256 value,bytes data)");
    bytes32 public constant EXECUTE_BATCH_TYPEHASH = keccak256(
        "ExecuteBatch(Call[] calls,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
    );
    bytes32 public constant ROTATE_TYPEHASH = keccak256(
        "RotateTip(address newTip,uint96 nonce,uint256 deadline)"
    );

    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;

    // Packed into a single 32-byte storage slot (20 + 12 bytes)
    address public currentTip;
    uint96 public nonce;

    event Executed(address indexed to, uint256 value, uint96 indexed nonce, address newTip);
    event BatchExecuted(uint96 indexed nonce, uint256 calls, address newTip);
    event TipRotated(address indexed oldTip, address indexed newTip, uint96 indexed nonce);

    error ZeroAddress();
    error ZeroPrivateKey();
    error ExpiredDeadline();
    error InvalidSignature();
    error InvalidChainLink();
    error CallFailed(bytes reason);
    error EmptyBatch();
    error BatchCallFailed(uint256 index, bytes reason);

    constructor(address initialTip) {
        if (initialTip == address(0)) revert ZeroAddress();
        currentTip = initialTip;
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    receive() external payable {}

    /// @notice Execute a call by signing with the predecessor key of `currentTip`.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes memory result) {
        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(
            abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), currentNonce, deadline)
        );

        address signer = _verifyChainSignature(structHash, deadline, v, r, s);

        // Effects before interactions (prevents replay/reentrancy)
        currentTip = signer;
        unchecked {
            nonce = currentNonce + 1;
        }

        (bool ok, bytes memory ret) = to.call{value: value}(data);
        if (!ok) revert CallFailed(ret);

        emit Executed(to, value, currentNonce, signer);
        return ret;
    }

    /// @notice Execute several calls, in order, for one signature and one chain key.
    /// @dev All or nothing: a failing call reverts the batch and spends no key. A signature
    ///      publishes the key of the call before it, so two wallet transactions in a row are
    ///      only safe once the first is final. Batch the steps of one action instead.
    function executeBatch(
        Call[] calldata calls,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes[] memory results) {
        uint256 count = calls.length;
        if (count == 0) revert EmptyBatch();

        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(
            abi.encode(EXECUTE_BATCH_TYPEHASH, _hashCalls(calls), currentNonce, deadline)
        );

        address signer = _verifyChainSignature(structHash, deadline, v, r, s);

        // Effects before interactions (prevents replay/reentrancy)
        currentTip = signer;
        unchecked {
            nonce = currentNonce + 1;
        }

        results = new bytes[](count);
        for (uint256 i = 0; i < count; ++i) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert BatchCallFailed(i, ret);
            results[i] = ret;
        }

        emit BatchExecuted(currentNonce, count, signer);
    }

    /// @notice Switch to a fresh key chain before reaching index 0.
    function rotateTip(
        address newTip,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (newTip == address(0)) revert ZeroAddress();

        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(
            abi.encode(ROTATE_TYPEHASH, newTip, currentNonce, deadline)
        );

        _verifyChainSignature(structHash, deadline, v, r, s);

        address oldTip = currentTip;
        currentTip = newTip;
        unchecked {
            nonce = currentNonce + 1;
        }

        emit TipRotated(oldTip, newTip, currentNonce);
    }

    /// @notice Derives the Ethereum address for a raw private key via the ecrecover precompile.
    ///         Sets h = 0, R = G (v = 27, r = Gx), s = (k * Gx) mod N so Q = k * G.
    function deriveAddress(uint256 pk) public pure returns (address) {
        uint256 k = pk % SECP256K1_N;
        if (k == 0) revert ZeroPrivateKey();

        return ecrecover(
            bytes32(0),
            27,
            bytes32(SECP256K1_GX),
            bytes32(mulmod(k, SECP256K1_GX, SECP256K1_N))
        );
    }

    function domainSeparator() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID
            ? _CACHED_DOMAIN_SEPARATOR
            : _buildDomainSeparator();
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    /// @dev EIP-712 hash of a Call[]: the hash of the concatenated struct hashes of its elements.
    function _hashCalls(Call[] calldata calls) private pure returns (bytes32) {
        bytes32[] memory callHashes = new bytes32[](calls.length);
        for (uint256 i = 0; i < calls.length; ++i) {
            callHashes[i] = keccak256(
                abi.encode(CALL_TYPEHASH, calls[i].to, calls[i].value, keccak256(calls[i].data))
            );
        }
        return keccak256(abi.encodePacked(callHashes));
    }

    function _verifyChainSignature(
        bytes32 structHash,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal view returns (address signer) {
        if (block.timestamp > deadline) revert ExpiredDeadline();
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N) revert InvalidSignature();

        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();

        // Hash the 20-byte signer address to derive the next key and verify it matches currentTip
        uint256 nextPk = uint256(keccak256(abi.encodePacked(signer)));
        if (deriveAddress(nextPk) != currentTip) revert InvalidChainLink();
    }
}
