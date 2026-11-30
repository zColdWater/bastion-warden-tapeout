// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ITapeOutProcessor} from "./interfaces/ITapeOut.sol";
import {BastionRegistry} from "./BastionRegistry.sol";

/// @title BastionGuard
/// @notice A smart account for an AI agent whose every outgoing call is decided by a TapeOut circuit on X Layer.
///
/// The decision logic is not Solidity: it is an audited NAND netlist stored in a TapeOut processor contract and
/// evaluated with `eval(id, inputs)` on every action. The guard only computes 8 facts about the proposed call,
/// packs them LSB-first (TAP-02 section 5), and obeys the circuit's two output bits:
///
///   input bit 0 allowlisted      target is on the owner's allowlist
///   input bit 1 withinTxCap      value <= perTxCap
///   input bit 2 withinDailyCap   spentToday + value <= dailyCap
///   input bit 3 cosigned         the human cosigner approved this exact action hash
///   input bit 4 highValue        value >= highValueThreshold
///   input bit 5 targetAudited    BastionRegistry: target has a live, passing ShipBastion attestation (codehash-bound)
///   input bit 6 selectorAllowed  the 4-byte selector (0x00000000 for plain transfers) is allowed
///   input bit 7 paused           the owner paused the agent
///   output bit 0 ALLOW           execute the call
///   output bit 1 ESCALATE        do not execute; request human co-signature
///
/// Before trusting the circuit, the guard requires BastionRegistry.isCircuitCleared(processor, policyId): the policy
/// circuit itself must carry a passing audit whose netlist hash and TapeOut implementation still match. If the
/// circuit, the processor, or the evaluation reverts, the guard fails closed.
contract BastionGuard {
    BastionRegistry public immutable registry;

    address public owner;
    address public agent;
    address public cosigner;
    ITapeOutProcessor public processor;
    uint256 public policyId;

    uint256 public perTxCap;
    uint256 public dailyCap;
    uint256 public highValueThreshold;
    uint256 public spentToday;
    uint256 public spentDay;
    bool public paused;
    uint256 public nonce;

    mapping(address => bool) public allowlisted;
    mapping(bytes4 => bool) public selectorAllowed;
    mapping(bytes32 => bool) public cosigned;

    uint256 private _lock = 1;

    event PolicySet(address indexed processor, uint256 indexed policyId);
    event LimitsSet(uint256 perTxCap, uint256 dailyCap, uint256 highValueThreshold);
    event AgentSet(address indexed agent);
    event CosignerSet(address indexed cosigner);
    event AllowlistSet(address indexed target, bool allowed);
    event SelectorSet(bytes4 indexed selector, bool allowed);
    event Paused(bool paused);
    event Cosigned(bytes32 indexed actionHash);
    event Decision(
        bytes32 indexed actionHash, address indexed target, uint256 value, bytes1 inputs, bytes1 outputs, bool allowed, bool escalated
    );
    event Executed(bytes32 indexed actionHash, address indexed target, uint256 value, bytes result);

    error NotOwner();
    error NotAgent();
    error NotCosigner();
    error ZeroAddress();
    error Reentrancy();
    error PolicyNotCleared(uint8 status);
    error PolicyEvalFailed();
    error CallFailed(bytes reason);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(
        BastionRegistry registry_,
        ITapeOutProcessor processor_,
        uint256 policyId_,
        address owner_,
        address agent_,
        address cosigner_,
        uint256 perTxCap_,
        uint256 dailyCap_,
        uint256 highValueThreshold_
    ) {
        if (address(registry_) == address(0) || address(processor_) == address(0) || owner_ == address(0)) revert ZeroAddress();
        registry = registry_;
        processor = processor_;
        policyId = policyId_;
        owner = owner_;
        agent = agent_;
        cosigner = cosigner_;
        perTxCap = perTxCap_;
        dailyCap = dailyCap_;
        highValueThreshold = highValueThreshold_;
        emit PolicySet(address(processor_), policyId_);
        emit AgentSet(agent_);
        emit CosignerSet(cosigner_);
        emit LimitsSet(perTxCap_, dailyCap_, highValueThreshold_);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ owner

    function setPolicy(ITapeOutProcessor processor_, uint256 policyId_) external onlyOwner {
        if (address(processor_) == address(0)) revert ZeroAddress();
        processor = processor_;
        policyId = policyId_;
        emit PolicySet(address(processor_), policyId_);
    }

    function setLimits(uint256 perTxCap_, uint256 dailyCap_, uint256 highValueThreshold_) external onlyOwner {
        perTxCap = perTxCap_;
        dailyCap = dailyCap_;
        highValueThreshold = highValueThreshold_;
        emit LimitsSet(perTxCap_, dailyCap_, highValueThreshold_);
    }

    function setAgent(address agent_) external onlyOwner {
        agent = agent_;
        emit AgentSet(agent_);
    }

    function setCosigner(address cosigner_) external onlyOwner {
        cosigner = cosigner_;
        emit CosignerSet(cosigner_);
    }

    function setAllowlist(address target, bool allowed) external onlyOwner {
        allowlisted[target] = allowed;
        emit AllowlistSet(target, allowed);
    }

    function setSelector(bytes4 selector, bool allowed) external onlyOwner {
        selectorAllowed[selector] = allowed;
        emit SelectorSet(selector, allowed);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit Paused(paused_);
    }

    /// @notice Owner can always withdraw (the guard constrains the agent, never the owner).
    function ownerCall(address target, uint256 value, bytes calldata data) external onlyOwner nonReentrant returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
        return ret;
    }

    // ------------------------------------------------------------------ cosigner

    function cosign(bytes32 hash) external {
        if (msg.sender != cosigner || cosigner == address(0)) revert NotCosigner();
        cosigned[hash] = true;
        emit Cosigned(hash);
    }

    // ------------------------------------------------------------------ views

    function actionHash(address target, uint256 value, bytes calldata data, uint256 nonce_) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), target, value, keccak256(data), nonce_));
    }

    function _today() internal view returns (uint256) {
        return block.timestamp / 1 days;
    }

    function _spentTodayView() internal view returns (uint256) {
        return spentDay == _today() ? spentToday : 0;
    }

    function _selector(bytes calldata data) internal pure returns (bytes4 sel) {
        if (data.length >= 4) sel = bytes4(data[:4]);
    }

    /// @notice The 8 policy input bits for a proposed action, packed LSB-first as TAP-02 requires.
    function policyInputs(address target, uint256 value, bytes calldata data) public view returns (bytes1) {
        bytes32 h = actionHash(target, value, data, nonce);
        uint8 b;
        if (allowlisted[target]) b |= 1 << 0;
        if (value <= perTxCap) b |= 1 << 1;
        if (_spentTodayView() + value <= dailyCap) b |= 1 << 2;
        if (cosigned[h]) b |= 1 << 3;
        if (value >= highValueThreshold) b |= 1 << 4;
        if (registry.isContractCleared(target)) b |= 1 << 5;
        if (selectorAllowed[_selector(data)]) b |= 1 << 6;
        if (paused) b |= 1 << 7;
        return bytes1(b);
    }

    /// @notice Policy circuit clearance status from BastionRegistry (fail closed on revert).
    function policyStatus() public view returns (uint8) {
        try registry.circuitStatus(address(processor), policyId) returns (BastionRegistry.Status s) {
            return uint8(s);
        } catch {
            return type(uint8).max;
        }
    }

    function _evaluate(bytes1 inputs) internal view returns (bool ok, bytes1 out) {
        try processor.eval(policyId, abi.encodePacked(inputs)) returns (bytes memory r) {
            if (r.length == 0) return (false, 0x00);
            return (true, r[0]);
        } catch {
            return (false, 0x00);
        }
    }

    /// @notice Dry run for agents and UIs: what would the TapeOut circuit decide right now?
    function preview(address target, uint256 value, bytes calldata data)
        external
        view
        returns (bytes1 inputs, bytes1 outputs, bool allowed, bool escalated, uint8 status)
    {
        inputs = policyInputs(target, value, data);
        status = policyStatus();
        bool ok;
        (ok, outputs) = _evaluate(inputs);
        allowed = ok && status == uint8(BastionRegistry.Status.CLEARED) && (uint8(outputs) & 1) == 1;
        escalated = ok && (uint8(outputs) & 2) == 2;
    }

    // ------------------------------------------------------------------ agent

    /// @notice Execute an agent action if and only if the audited TapeOut policy circuit outputs ALLOW.
    /// @return executed true if the call was made; false if the circuit denied or escalated (Decision event emitted).
    function execute(address target, uint256 value, bytes calldata data)
        external
        nonReentrant
        returns (bool executed, bytes memory result)
    {
        if (msg.sender != agent || agent == address(0)) revert NotAgent();
        uint8 status = policyStatus();
        if (status != uint8(BastionRegistry.Status.CLEARED)) revert PolicyNotCleared(status);

        bytes32 h = actionHash(target, value, data, nonce);
        bytes1 inputs = policyInputs(target, value, data);
        (bool ok, bytes1 out) = _evaluate(inputs);
        if (!ok) revert PolicyEvalFailed();
        bool allow = (uint8(out) & 1) == 1;
        bool escalate = (uint8(out) & 2) == 2;
        emit Decision(h, target, value, inputs, out, allow, escalate);
        if (!allow) return (false, "");

        // Effects before interaction.
        uint256 today = _today();
        if (spentDay != today) {
            spentDay = today;
            spentToday = 0;
        }
        spentToday += value;
        nonce++;
        delete cosigned[h];

        bool success;
        (success, result) = target.call{value: value}(data);
        if (!success) revert CallFailed(result);
        emit Executed(h, target, value, result);
        return (true, result);
    }
}
