// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal subset of ERC-20 the registry needs. The registry never
/// custodies tokens: it reads a balance (hold-to-use) and, if a fee is set,
/// burns via `burnFrom`. No `transfer` to the contract ever happens.
interface IHawkenToken {
    function balanceOf(address account) external view returns (uint256);
    function burnFrom(address account, uint256 amount) external;
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @title HawkenRegistry
/// @notice An on-chain, re-checkable record of hawken verdicts.
///
/// A hawken attestation is a deterministic document (see hawken/attest.py): anyone
/// who scans the same pack with the same hawken version computes the same
/// `attestationId`, `packDigest`, and `verdictDigest`. This contract records
/// that triple on-chain so a verdict published by one party can be verified by
/// anyone else — recompute locally, then read the chain and compare.
///
/// Utility of the $HAWKEN token: writing an attestation is **gated by how much
/// $HAWKEN the caller holds** (hold-to-use). To attest, an address must hold at
/// least `minHolding` $HAWKEN — the token stays in the caller's own wallet, it is
/// never locked, staked, or custodied here. Holding is simply the key that
/// opens write access to the shared registry.
///
/// Optionally the owner may also set a per-attestation burn `attestFee`; when
/// non-zero the caller pre-`approve`s it and it is burned via `burnFrom`,
/// shrinking supply as the registry is used. With `attestFee == 0` the utility
/// is pure hold-to-use and costs the caller nothing but gas.
///
/// Nothing here mints, transfers to a treasury, or lets the owner move user
/// funds. The only possible token movement is a burn the caller opted into.
contract HawkenRegistry {
    /// @dev An attestation as recorded on-chain. `attestationId` is the primary
    /// key; `packDigest` and `verdictDigest` let a verifier confirm which bytes
    /// were scanned and what hawken concluded.
    struct Attestation {
        address attester;      // who published it
        bytes32 packDigest;    // SHA-256 of the scanned pack files
        bytes32 verdictDigest; // SHA-256 of the canonical verdict
        uint32 mismatchCount;  // mismatches hawken found (0 == clean)
        uint64 timestamp;      // block time of recording
        string toolVersion;    // the hawken version that produced it
    }

    IHawkenToken public immutable token;

    /// @notice Minimum $HAWKEN an address must hold to write an attestation. The
    /// balance is only read, never moved — hold-to-use. See `setMinHolding`.
    uint256 public minHolding;

    /// @notice $HAWKEN burned per attestation (0 == no burn). See `setFee`.
    uint256 public attestFee;

    address public owner;

    /// @notice attestationId => recorded attestation (attester == 0 if unset).
    mapping(bytes32 => Attestation) public attestations;

    /// @notice Latest attestationId recorded for a given packDigest, so a
    /// consumer can look up "the current verdict for these bytes".
    mapping(bytes32 => bytes32) public latestForPack;

    uint256 public totalAttestations;
    uint256 public totalBurned;

    event Attested(
        bytes32 indexed attestationId,
        bytes32 indexed packDigest,
        bytes32 verdictDigest,
        address indexed attester,
        uint32 mismatchCount,
        uint256 burned,
        string toolVersion
    );
    event FeeChanged(uint256 oldFee, uint256 newFee);
    event MinHoldingChanged(uint256 oldMin, uint256 newMin);
    event OwnerChanged(address indexed oldOwner, address indexed newOwner);

    error AlreadyAttested(bytes32 attestationId);
    error InsufficientAllowance(uint256 have, uint256 need);
    error InsufficientHolding(uint256 have, uint256 need);
    error NotOwner();
    error ZeroToken();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address token_, uint256 minHolding_, uint256 attestFee_) {
        if (token_ == address(0)) revert ZeroToken();
        token = IHawkenToken(token_);
        minHolding = minHolding_;
        attestFee = attestFee_;
        owner = msg.sender;
        emit OwnerChanged(address(0), msg.sender);
        emit MinHoldingChanged(0, minHolding_);
        emit FeeChanged(0, attestFee_);
    }

    /// @notice Record an attestation. The caller must hold at least
    /// `minHolding` $HAWKEN (hold-to-use; the balance is only read, never moved).
    /// If `attestFee` is non-zero it is additionally burned from the caller,
    /// who must `approve` the registry for at least that amount first. Reverts
    /// if this exact `attestationId` was already recorded — an attestation is
    /// immutable, re-publishing the same verdict is a no-op by design.
    /// @param attestationId the hawken attestation id (binds version+pack+verdict)
    /// @param packDigest SHA-256 of the scanned pack files
    /// @param verdictDigest SHA-256 of the canonical verdict
    /// @param mismatchCount mismatches hawken found
    /// @param toolVersion the hawken version string
    function attest(
        bytes32 attestationId,
        bytes32 packDigest,
        bytes32 verdictDigest,
        uint32 mismatchCount,
        string calldata toolVersion
    ) external {
        if (attestations[attestationId].attester != address(0)) {
            revert AlreadyAttested(attestationId);
        }

        uint256 min = minHolding;
        if (min > 0) {
            uint256 held = token.balanceOf(msg.sender);
            if (held < min) revert InsufficientHolding(held, min);
        }

        uint256 fee = attestFee;
        if (fee > 0) {
            uint256 allowed = token.allowance(msg.sender, address(this));
            if (allowed < fee) revert InsufficientAllowance(allowed, fee);
            token.burnFrom(msg.sender, fee);
            totalBurned += fee;
        }

        attestations[attestationId] = Attestation({
            attester: msg.sender,
            packDigest: packDigest,
            verdictDigest: verdictDigest,
            mismatchCount: mismatchCount,
            timestamp: uint64(block.timestamp),
            toolVersion: toolVersion
        });
        latestForPack[packDigest] = attestationId;
        totalAttestations += 1;

        emit Attested(
            attestationId,
            packDigest,
            verdictDigest,
            msg.sender,
            mismatchCount,
            fee,
            toolVersion
        );
    }

    /// @notice True if this attestation id has been recorded on-chain.
    function isAttested(bytes32 attestationId) external view returns (bool) {
        return attestations[attestationId].attester != address(0);
    }

    /// @notice True if `account` currently holds enough $HAWKEN to attest.
    function canAttest(address account) external view returns (bool) {
        return minHolding == 0 || token.balanceOf(account) >= minHolding;
    }

    function setMinHolding(uint256 newMin) external onlyOwner {
        emit MinHoldingChanged(minHolding, newMin);
        minHolding = newMin;
    }

    function setFee(uint256 newFee) external onlyOwner {
        emit FeeChanged(attestFee, newFee);
        attestFee = newFee;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
