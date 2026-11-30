// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ITapeOutProcessor, ITapeOutFactory, IBeacon} from "./interfaces/ITapeOut.sol";

/// @title BastionRegistry
/// @notice On-chain ShipBastion audit attestations for TapeOut circuits and for ordinary contracts on X Layer.
///
/// A circuit attestation is bound, at attestation time and by this contract itself (not by the auditor's word), to:
///   - the processor being registered with the TapeOut processor factory (`isCPU`),
///   - sha256 of the netlist bytes read from the processor (`netlist(id)`),
///   - the circuit implementation behind the TapeOut beacon.
/// `circuitStatus` re-reads all three live. Because the TapeOut factory is not sealed (TAP-02 Open question 1),
/// any upgrade that alters stored netlists or evaluation code makes the clearance lapse automatically
/// (fail closed), instead of silently trusting a circuit that is no longer the one that was audited.
contract BastionRegistry {
    enum Verdict {
        NONE,
        PASS,
        WARN,
        FAIL
    }

    enum Status {
        NONE,
        CLEARED,
        NOT_CLEARED,
        REVOKED,
        NETLIST_DRIFT,
        IMPLEMENTATION_DRIFT,
        UNREGISTERED
    }

    struct CircuitAttestation {
        bytes32 netlistHash; // sha256(netlist(id)) at attestation time
        bytes32 reportHash; // sha256 of the canonical off-chain report (shipbastion-tapeout-audit/1)
        address implementation; // TapeOut circuit implementation behind the beacon
        address auditor;
        uint32 nIn;
        uint32 nOut;
        uint32 nState;
        uint32 gateCount;
        uint64 blockNumber;
        uint64 timestamp;
        Verdict verdict;
        uint8 riskScore; // 0 (none) .. 100 (maximal)
        bool revoked;
    }

    struct ContractAttestation {
        bytes32 codehash;
        bytes32 reportHash;
        address auditor;
        uint64 timestamp;
        Verdict verdict;
        uint8 riskScore;
        bool revoked;
    }

    ITapeOutFactory public immutable factory;
    IBeacon public immutable beacon;

    address public owner;
    address public pendingOwner;
    uint8 public maxRiskForClearance;
    mapping(address => bool) public isAuditor;

    mapping(bytes32 => CircuitAttestation) private _circuits; // key: keccak256(cpu, id)
    mapping(address => ContractAttestation) private _contracts;
    uint256 public attestationCount;

    event AuditorSet(address indexed auditor, bool enabled);
    event MaxRiskSet(uint8 maxRisk);
    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);
    event CircuitAttested(
        address indexed cpu,
        uint256 indexed id,
        address indexed auditor,
        Verdict verdict,
        uint8 riskScore,
        bytes32 netlistHash,
        bytes32 reportHash,
        address implementation,
        string uri
    );
    event ContractAttested(
        address indexed target, address indexed auditor, Verdict verdict, uint8 riskScore, bytes32 codehash, bytes32 reportHash, string uri
    );
    event CircuitRevoked(address indexed cpu, uint256 indexed id, address indexed by);
    event ContractRevoked(address indexed target, address indexed by);

    error NotOwner();
    error NotAuditor();
    error NotPendingOwner();
    error ZeroAddress();
    error InvalidVerdict();
    error InvalidRisk();
    error UnregisteredProcessor(address cpu);
    error NoCode(address target);
    error NoAttestation();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyAuditor() {
        if (!isAuditor[msg.sender]) revert NotAuditor();
        _;
    }

    constructor(ITapeOutFactory factory_, IBeacon beacon_, address owner_, uint8 maxRisk_) {
        if (address(factory_) == address(0) || address(beacon_) == address(0) || owner_ == address(0)) revert ZeroAddress();
        if (maxRisk_ > 100) revert InvalidRisk();
        factory = factory_;
        beacon = beacon_;
        owner = owner_;
        maxRiskForClearance = maxRisk_;
        emit OwnershipTransferred(address(0), owner_);
        emit MaxRiskSet(maxRisk_);
    }

    // ------------------------------------------------------------------ admin

    function setAuditor(address auditor, bool enabled) external onlyOwner {
        if (auditor == address(0)) revert ZeroAddress();
        isAuditor[auditor] = enabled;
        emit AuditorSet(auditor, enabled);
    }

    function setMaxRisk(uint8 maxRisk) external onlyOwner {
        if (maxRisk > 100) revert InvalidRisk();
        maxRiskForClearance = maxRisk;
        emit MaxRiskSet(maxRisk);
    }

    function transferOwnership(address to) external onlyOwner {
        pendingOwner = to;
        emit OwnershipTransferStarted(owner, to);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    // ------------------------------------------------------------------ attest

    /// @notice Record an audit of TapeOut circuit (cpu, id). Netlist hash, shape and implementation are read here.
    function attestCircuit(address cpu, uint256 id, Verdict verdict, uint8 riskScore, bytes32 reportHash, string calldata uri)
        external
        onlyAuditor
        returns (bytes32 netlistHash)
    {
        if (verdict == Verdict.NONE) revert InvalidVerdict();
        if (riskScore > 100) revert InvalidRisk();
        if (!factory.isCPU(cpu)) revert UnregisteredProcessor(cpu);
        CircuitAttestation storage a = _circuits[circuitKey(cpu, id)];
        (a.nIn, a.nOut, a.nState, a.gateCount) = ITapeOutProcessor(cpu).circuitInfo(id);
        netlistHash = sha256(ITapeOutProcessor(cpu).netlist(id));
        address impl = beacon.implementation();
        a.netlistHash = netlistHash;
        a.reportHash = reportHash;
        a.implementation = impl;
        a.auditor = msg.sender;
        a.blockNumber = uint64(block.number);
        a.timestamp = uint64(block.timestamp);
        a.verdict = verdict;
        a.riskScore = riskScore;
        a.revoked = false;
        unchecked {
            attestationCount++;
        }
        emit CircuitAttested(cpu, id, msg.sender, verdict, riskScore, netlistHash, reportHash, impl, uri);
    }

    /// @notice Record an audit of an ordinary contract (e.g. a target an AI agent wants to call). Bound to its codehash.
    function attestContract(address target, Verdict verdict, uint8 riskScore, bytes32 reportHash, string calldata uri)
        external
        onlyAuditor
    {
        if (verdict == Verdict.NONE) revert InvalidVerdict();
        if (riskScore > 100) revert InvalidRisk();
        if (target.code.length == 0) revert NoCode(target);
        bytes32 codehash = target.codehash;
        _contracts[target] = ContractAttestation({
            codehash: codehash,
            reportHash: reportHash,
            auditor: msg.sender,
            timestamp: uint64(block.timestamp),
            verdict: verdict,
            riskScore: riskScore,
            revoked: false
        });
        unchecked {
            attestationCount++;
        }
        emit ContractAttested(target, msg.sender, verdict, riskScore, codehash, reportHash, uri);
    }

    function revokeCircuit(address cpu, uint256 id) external {
        CircuitAttestation storage a = _circuits[circuitKey(cpu, id)];
        if (a.verdict == Verdict.NONE) revert NoAttestation();
        if (msg.sender != a.auditor && msg.sender != owner) revert NotAuditor();
        a.revoked = true;
        emit CircuitRevoked(cpu, id, msg.sender);
    }

    function revokeContract(address target) external {
        ContractAttestation storage a = _contracts[target];
        if (a.verdict == Verdict.NONE) revert NoAttestation();
        if (msg.sender != a.auditor && msg.sender != owner) revert NotAuditor();
        a.revoked = true;
        emit ContractRevoked(target, msg.sender);
    }

    // ------------------------------------------------------------------ views

    function circuitKey(address cpu, uint256 id) public pure returns (bytes32) {
        return keccak256(abi.encode(cpu, id));
    }

    function getCircuitAttestation(address cpu, uint256 id) external view returns (CircuitAttestation memory) {
        return _circuits[circuitKey(cpu, id)];
    }

    function getContractAttestation(address target) external view returns (ContractAttestation memory) {
        return _contracts[target];
    }

    /// @notice Live status: re-checks registration, netlist bytes and beacon implementation against the attestation.
    function circuitStatus(address cpu, uint256 id) public view returns (Status) {
        CircuitAttestation storage a = _circuits[circuitKey(cpu, id)];
        if (a.verdict == Verdict.NONE) return Status.NONE;
        if (a.revoked) return Status.REVOKED;
        if (!factory.isCPU(cpu)) return Status.UNREGISTERED;
        if (beacon.implementation() != a.implementation) return Status.IMPLEMENTATION_DRIFT;
        if (sha256(ITapeOutProcessor(cpu).netlist(id)) != a.netlistHash) return Status.NETLIST_DRIFT;
        if (a.verdict == Verdict.FAIL || a.riskScore > maxRiskForClearance) return Status.NOT_CLEARED;
        return Status.CLEARED;
    }

    function isCircuitCleared(address cpu, uint256 id) external view returns (bool) {
        return circuitStatus(cpu, id) == Status.CLEARED;
    }

    /// @notice A contract is cleared while its code is byte-identical to the audited code.
    function isContractCleared(address target) public view returns (bool) {
        ContractAttestation storage a = _contracts[target];
        return a.verdict != Verdict.NONE && a.verdict != Verdict.FAIL && !a.revoked && a.riskScore <= maxRiskForClearance
            && target.codehash == a.codehash;
    }
}
