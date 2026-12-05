// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @title HashChainWallet
/// @notice A smart contract wallet authenticated by a one-time ECDSA key chain instead of one
///         long-lived key.
/// @dev The owner builds a chain off-chain from a secret seed `pk[0]`:
///
///          addr[i]   = address(pk[i])
///          pk[i + 1] = keccak256(bytes20(addr[i])) mod N
///
///      and deploys the wallet holding `addr[L]`. Keys are spent backward: the call for nonce 0
///      is signed by `pk[L - 1]`, the next by `pk[L - 2]`, down to `pk[0]`. The wallet accepts a
///      signature when the recovered signer's address hashes to the key of `currentTip`, and
///      then makes that signer the new tip.
///
///      A signature publishes its signer's address, and with it every key above that one in
///      the chain, but never a key below it. The wallet cannot enforce the rules that follow
///      from that. The owner must:
///
///      - use a chain for one wallet on one network only;
///      - sign for nonce `k + 1` only once the call for nonce `k` is final, because that
///        signature publishes the key that signed nonce `k`;
///      - keep nothing at the chain's own addresses, whose keys become public;
///      - spend the last key, `pk[0]`, on `rotateTip`. After any other use no signer is left.
///
///      See README.md and SECURITY.md for the full model.
contract HashChainWallet {
    /// @dev Order of the secp256k1 group.
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    /// @dev `N / 2`. A signature with `s` above it is the malleable twin of one below it.
    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    /// @dev x coordinate of the secp256k1 generator `G`. Its y coordinate is even.
    uint256 internal constant SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    string private constant NAME = "HashChainWallet";
    string private constant VERSION = "1";

    bytes32 private constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant NAME_HASH = keccak256(bytes(NAME));
    bytes32 private constant VERSION_HASH = keccak256(bytes(VERSION));

    /// @notice EIP-712 type hash of the message `execute` verifies.
    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address to,uint256 value,bytes data,uint256 minGas,uint96 nonce,uint256 deadline)"
    );
    /// @notice EIP-712 type hash of one entry of a batch.
    bytes32 public constant CALL_TYPEHASH = keccak256("Call(address to,uint256 value,bytes data)");
    /// @notice EIP-712 type hash of the message `executeBatch` verifies.
    bytes32 public constant EXECUTE_BATCH_TYPEHASH = keccak256(
        "ExecuteBatch(Call[] calls,uint256 minGas,uint96 nonce,uint256 deadline)Call(address to,uint256 value,bytes data)"
    );
    /// @notice EIP-712 type hash of the message `rotateTip` verifies.
    bytes32 public constant ROTATE_TYPEHASH = keccak256("RotateTip(address newTip,uint96 nonce,uint256 deadline)");

    /// @notice One call of a batch.
    /// @param to Contract or account to call.
    /// @param value Wei to send with the call.
    /// @param data Calldata for `to`.
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;

    /// @notice Address at the top of the unspent part of the chain. The next signer is the one
    ///         whose address hashes to this address's key.
    /// @dev Shares storage slot 0 with `nonce` (20 + 12 bytes).
    address public currentTip;
    /// @notice Number of signatures the wallet has accepted. Part of every signed message.
    uint96 public nonce;

    /// @notice A signed call ran.
    /// @param to Target of the call.
    /// @param value Wei sent with it.
    /// @param nonce Wallet nonce the call was signed for.
    /// @param newTip The signer, now the wallet's tip.
    event Executed(address indexed to, uint256 value, uint96 indexed nonce, address newTip);
    /// @notice A signed batch ran.
    /// @param nonce Wallet nonce the batch was signed for.
    /// @param calls Number of calls in the batch.
    /// @param newTip The signer, now the wallet's tip.
    event BatchExecuted(uint96 indexed nonce, uint256 calls, address newTip);
    /// @notice The wallet moved onto a new key chain.
    /// @param oldTip Tip before the rotation.
    /// @param newTip Tip of the new chain.
    /// @param nonce Wallet nonce the rotation was signed for.
    event TipRotated(address indexed oldTip, address indexed newTip, uint96 indexed nonce);

    /// @notice A tip address was zero.
    error ZeroAddress();
    /// @notice A private key was zero modulo the group order.
    error ZeroPrivateKey();
    /// @notice `block.timestamp` is past the signature's deadline.
    error ExpiredDeadline();
    /// @notice The signature is malformed, malleable (high `s`) or recovers no signer.
    error InvalidSignature();
    /// @notice The signer's address does not hash to the key of `currentTip`.
    error InvalidChainLink();
    /// @notice The call failed. `reason` is what it returned.
    error CallFailed(bytes reason);
    /// @notice A batch held no calls.
    error EmptyBatch();
    /// @notice Call `index` of a batch failed. `reason` is what it returned.
    error BatchCallFailed(uint256 index, bytes reason);
    /// @notice The wallet was asked to call itself.
    error SelfCall();
    /// @notice Less gas is left for the calls than the signature asks for.
    error InsufficientGas();
    /// @notice This network's `ecrecover` does not derive addresses the way the wallet needs.
    error UnsupportedEcrecover();

    /// @param initialTip `addr[L]` of the owner's chain. It cannot be checked on-chain: a wallet
    ///        deployed with any other address can never be spent from.
    constructor(address initialTip) {
        if (initialTip == address(0)) revert ZeroAddress();

        // Every signature check depends on `deriveAddress`. Refuse to exist on a network whose
        // precompile gets it wrong, for the low-s (key 1) and high-s (key 2) case alike.
        if (
            deriveAddress(1) != 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf ||
            deriveAddress(2) != 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF
        ) revert UnsupportedEcrecover();

        currentTip = initialTip;
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    /// @notice Accepts plain ETH transfers.
    receive() external payable {}

    /// @notice Runs one call for a signature from the key below `currentTip`. Anyone may relay it.
    /// @dev A failing call reverts the whole transaction: no key is spent and the signature
    ///      stays valid until `deadline`.
    ///
    ///      Whoever relays the signature chooses the transaction's gas, and the call gets at most
    ///      63/64 of what is left (EIP-150). A target that survives running out of gas inside
    ///      itself could be starved into a result the owner did not sign for. `minGas` is the
    ///      owner's floor: with less gas than that left at the call, the transaction reverts.
    /// @param to Contract or account to call. Not the wallet itself.
    /// @param value Wei to send from the wallet's balance.
    /// @param data Calldata for `to`.
    /// @param minGas Least gas that must be left when the wallet makes the call. Zero sets no floor.
    /// @param deadline Last `block.timestamp` at which the signature is accepted.
    /// @param v Recovery id of the signature, 27 or 28.
    /// @param r First half of the signature.
    /// @param s Second half of the signature, at most `N / 2`.
    /// @return result What the call returned.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 minGas,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes memory result) {
        if (to == address(this)) revert SelfCall();

        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(
            abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), minGas, currentNonce, deadline)
        );
        address signer = _verifyChainSignature(structHash, deadline, v, r, s);

        // Effects before the interaction: the signature is spent by the time `to` runs.
        _advance(signer, currentNonce);

        // The relayer chose the gas. The owner chose the least the call may start with.
        if (gasleft() < minGas) revert InsufficientGas();
        bool ok;
        (ok, result) = to.call{value: value}(data);
        if (!ok) revert CallFailed(result);

        emit Executed(to, value, currentNonce, signer);
    }

    /// @notice Runs several calls, in order, for one signature and one chain key.
    /// @dev All or nothing: a failing call reverts the batch and spends no key. This is how an
    ///      action of several steps is sent, because two wallet transactions in a row are only
    ///      safe once the first is final.
    /// @param calls The calls to run. None may target the wallet itself.
    /// @param minGas Least gas that must be left when the wallet makes the first call, for all of
    ///        them together. Zero sets no floor. See `execute`.
    /// @param deadline Last `block.timestamp` at which the signature is accepted.
    /// @param v Recovery id of the signature, 27 or 28.
    /// @param r First half of the signature.
    /// @param s Second half of the signature, at most `N / 2`.
    /// @return results What each call returned.
    function executeBatch(
        Call[] calldata calls,
        uint256 minGas,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes[] memory results) {
        uint256 count = calls.length;
        if (count == 0) revert EmptyBatch();

        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(
            abi.encode(EXECUTE_BATCH_TYPEHASH, _hashCalls(calls), minGas, currentNonce, deadline)
        );
        address signer = _verifyChainSignature(structHash, deadline, v, r, s);

        // Effects before the interactions: the signature is spent by the time the calls run.
        _advance(signer, currentNonce);

        results = new bytes[](count);
        // The relayer chose the gas. The owner chose the least the calls may start with.
        if (gasleft() < minGas) revert InsufficientGas();
        for (uint256 i = 0; i < count; ++i) {
            Call calldata call = calls[i];
            if (call.to == address(this)) revert SelfCall();
            (bool ok, bytes memory ret) = call.to.call{value: call.value}(call.data);
            if (!ok) revert BatchCallFailed(i, ret);
            results[i] = ret;
        }

        emit BatchExecuted(currentNonce, count, signer);
    }

    /// @notice Moves the wallet onto a fresh key chain. Meant for the old chain's last key.
    /// @dev `newTip` cannot be checked on-chain. Rotating to an address that is not the tip of
    ///      a chain the owner holds locks the wallet for good.
    /// @param newTip `addr[L]` of the new chain.
    /// @param deadline Last `block.timestamp` at which the signature is accepted.
    /// @param v Recovery id of the signature, 27 or 28.
    /// @param r First half of the signature.
    /// @param s Second half of the signature, at most `N / 2`.
    function rotateTip(address newTip, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        if (newTip == address(0)) revert ZeroAddress();

        uint96 currentNonce = nonce;
        bytes32 structHash = keccak256(abi.encode(ROTATE_TYPEHASH, newTip, currentNonce, deadline));
        _verifyChainSignature(structHash, deadline, v, r, s);

        address oldTip = currentTip;
        _advance(newTip, currentNonce);

        emit TipRotated(oldTip, newTip, currentNonce);
    }

    /// @notice Lets the wallet receive ERC-721 tokens sent with `safeTransferFrom`.
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    /// @notice Lets the wallet receive ERC-1155 tokens.
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    /// @notice Lets the wallet receive ERC-1155 tokens sent in batches.
    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    /// @notice ERC-165: the wallet is an ERC-721 and an ERC-1155 token receiver.
    /// @param interfaceId The interface asked about.
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == 0x01ffc9a7 || // ERC-165
            interfaceId == 0x150b7a02 || // ERC-721 token receiver
            interfaceId == 0x4e2312e0; // ERC-1155 token receiver
    }

    /// @notice ERC-5267: the EIP-712 domain the wallet's signatures are bound to.
    function eip712Domain()
        external
        view
        returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        )
    {
        return (hex"0f", NAME, VERSION, block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    /// @notice Address of the private key `pk mod N`, computed with one `ecrecover` call.
    /// @dev The precompile returns the address of `r^-1 * (s * R - h * G)`. With `h = 0`,
    ///      `R = G` (`v = 27`, `r = Gx`) and `s = k * Gx mod N` that point is `k * G`. The
    ///      precompile does not require a low `s`, and `s` here is above `N / 2` half the time.
    /// @param pk A private key. Reduced modulo `N`, and not zero after that.
    function deriveAddress(uint256 pk) public pure returns (address) {
        uint256 k = pk % SECP256K1_N;
        if (k == 0) revert ZeroPrivateKey();

        return ecrecover(bytes32(0), 27, bytes32(SECP256K1_GX), bytes32(mulmod(k, SECP256K1_GX, SECP256K1_N)));
    }

    /// @notice EIP-712 domain separator. Follows `block.chainid` if the network forks.
    function domainSeparator() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID ? _CACHED_DOMAIN_SEPARATOR : _buildDomainSeparator();
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @dev EIP-712 hash of a `Call[]`: the hash of the concatenated struct hashes of its elements.
    function _hashCalls(Call[] calldata calls) private pure returns (bytes32) {
        bytes32[] memory callHashes = new bytes32[](calls.length);
        for (uint256 i = 0; i < calls.length; ++i) {
            callHashes[i] = keccak256(abi.encode(CALL_TYPEHASH, calls[i].to, calls[i].value, keccak256(calls[i].data)));
        }
        return keccak256(abi.encodePacked(callHashes));
    }

    /// @dev Recovers the signer of `structHash` and requires it to be the key below the tip:
    ///      `address(keccak256(bytes20(signer)) mod N)` must equal `currentTip`.
    function _verifyChainSignature(
        bytes32 structHash,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) private view returns (address signer) {
        if (block.timestamp > deadline) revert ExpiredDeadline();
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N) revert InvalidSignature();

        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();

        // The hash covers the 20 raw address bytes, not a padded word.
        uint256 tipKey = uint256(keccak256(abi.encodePacked(signer)));
        if (deriveAddress(tipKey) != currentTip) revert InvalidChainLink();
    }

    /// @dev Spends the signature for `usedNonce`: one write to slot 0.
    function _advance(address newTip, uint96 usedNonce) private {
        currentTip = newTip;
        unchecked {
            nonce = usedNonce + 1;
        }
    }
}
