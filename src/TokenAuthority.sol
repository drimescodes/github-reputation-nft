// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@oasisprotocol/sapphire-contracts/contracts/Sapphire.sol";
import "@oasisprotocol/sapphire-contracts/contracts/EthereumUtils.sol";

contract TokenAuthority is Ownable {
    struct Keypair {
        bytes pubKey;
        bytes privKey;
    }
    struct Execution {
        uint256 kernelId;
        bytes result;
        bytes proof;
        bool isValidated;
        bool opinion;
        string opinionDetails;
        string err;
    }

    mapping(address => bool) private whitelist;
    mapping(bytes32 => bool) private runtimeDigests;
    mapping(uint256 => bool) private kernels;
    Keypair private signingKeypair;
    Keypair private accessKeypair;

    constructor(address initialOwner) Ownable(initialOwner) {
        signingKeypair = _generateKey();
        accessKeypair = _generateKey();
        kernels[1465] = true;
        whitelist[address(0xc770EAc29244C1F88E14a61a6B99d184bfAe93f5)] = true;
        runtimeDigests[
            0x876924e18dd46dd3cbcad570a87137bbd828a7d0f3cad309f78ad2c9402eeeb7
        ] = true;
    }

    modifier onlyAuthorized(bytes calldata auth) { (bytes32 entryId, bytes memory accessToken,,,,,) = abi.decode(auth, (bytes32, bytes, bytes32, bytes, uint256, uint256, bytes)); require(_verifyAccessToken(entryId, accessToken)); _; }
    modifier onlyValidated(bytes calldata executionPlan) { require(_verifyExecutionPlan(executionPlan)); _; }

    function _validateExecution(bytes calldata executionPlan) external view returns (bytes memory) {
        Execution[] memory _executions = abi.decode(executionPlan, (Execution[]));
        for (uint256 i = 0; i < _executions.length; i++) {
            if (_executions[i].kernelId == 1465) {
                if (_executions[i].result.length > 0) {
                    _executions[i].isValidated = true;
                    _executions[i].opinion = true;
                } else {
                    _executions[i].isValidated = false;
                    _executions[i].opinion = false;
                    _executions[i].opinionDetails = "Kernel returned an empty result.";
                }
            }
        }
        return abi.encode(_executions);
    }

    function sign(bytes calldata auth, address senderAddress, bytes calldata executionPlan, bytes calldata functionParams, bytes calldata kernelParams, bytes calldata kernelResponses) external view onlyValidated(executionPlan) onlyAuthorized(auth) returns (bytes memory, bytes32, bytes memory, bool) {
        (,,,, uint256 nonce,,) = abi.decode(auth, (bytes32, bytes, bytes32, bytes, uint256, uint256, bytes));
        bytes32 kernelResponsesDigest = keccak256(abi.encodePacked(kernelResponses, senderAddress));
        bytes memory kernelResponsesSignature = Sapphire.sign(Sapphire.SigningAlg.Secp256k1PrehashedKeccak256, signingKeypair.privKey, abi.encodePacked(kernelResponsesDigest), "");
        
        // === FIX #1: Removed "EthereumUtils." from the type name ===
        (, SignatureRSV memory kernelResponsesRSV) = EthereumUtils.toEthereumSignature(signingKeypair.pubKey, kernelResponsesDigest, kernelResponsesSignature);
        
        bytes memory kernelResponsesSignatureEth = abi.encodePacked(kernelResponsesRSV.r, kernelResponsesRSV.s, uint8(kernelResponsesRSV.v));
        bytes32 functionParamsDigest = keccak256(functionParams);
        bytes32 kernelParamsDigest = keccak256(abi.encodePacked(kernelParams, senderAddress));
        bool finalOpinion = _getFinalOpinion(executionPlan);
        bytes32 dataDigest = keccak256(abi.encodePacked(functionParamsDigest, kernelParamsDigest, senderAddress, nonce, finalOpinion));
        bytes memory signature = Sapphire.sign(Sapphire.SigningAlg.Secp256k1PrehashedKeccak256, signingKeypair.privKey, abi.encodePacked(dataDigest), "");
        
        // === FIX #2: Removed "EthereumUtils." from the type name ===
        (, SignatureRSV memory rsv) = EthereumUtils.toEthereumSignature(signingKeypair.pubKey, dataDigest, signature);
        
        bytes memory signatureToken = abi.encodePacked(rsv.r, rsv.s, uint8(rsv.v));
        return (kernelResponsesSignatureEth, kernelParamsDigest, signatureToken, finalOpinion);
    }

    // --- Helper and Admin Functions (No Changes Needed) ---
    function _generateKey() private view returns (Keypair memory) { (bytes memory pubKey, bytes memory privKey) = Sapphire.generateSigningKeyPair(Sapphire.SigningAlg.Secp256k1PrehashedKeccak256, Sapphire.randomBytes(32, "")); return Keypair(pubKey, privKey); }
    function _verifyAccessToken(bytes32 entryId, bytes memory accessToken) private view returns (bool) { bytes memory digest = abi.encodePacked(keccak256(abi.encode(entryId))); return Sapphire.verify(Sapphire.SigningAlg.Secp256k1PrehashedKeccak256, accessKeypair.pubKey, digest, "", accessToken); }
    function _verifyExecutionPlan(bytes calldata executionPlan) private pure returns (bool) { Execution[] memory executions = abi.decode(executionPlan, (Execution[])); for (uint256 i = 0; i < executions.length; i++) { if (!executions[i].isValidated) return false; } return true; }
    function _getFinalOpinion(bytes calldata executionPlan) private pure returns (bool) { Execution[] memory executions = abi.decode(executionPlan, (Execution[])); for (uint256 i = 0; i < executions.length; i++) { if (!executions[i].opinion) return false; } return true; }
    function getSigningKeypairPublicKey() external view returns (bytes memory, address) { address signingKeypairAddress = EthereumUtils.k256PubkeyToEthereumAddress(signingKeypair.pubKey); return (signingKeypair.pubKey, signingKeypairAddress); }
    function setKernel(uint256 kernelId, bool allowed) external onlyOwner { kernels[kernelId] = allowed; }
    function getOpinion(bytes calldata auth, bytes calldata executionPlan) external view onlyAuthorized(auth) returns (bytes memory) { try this._validateExecution(executionPlan) returns (bytes memory result) { return result; } catch { return executionPlan; } }
}
