// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title GitHub Reputation Badge (v2)
/// @notice Soulbound ERC-721 minted against an EIP-712 attestation signed by an off-chain scorer.
/// @dev Trust model: whoever holds the `attestor` key decides scores. The contract only checks that the
///      attestation is authentic, unexpired, meant for the caller, and newer than the last one used.
contract ReputationBadge is ERC721, EIP712, Ownable2Step {
    using Strings for uint256;

    struct Attestation {
        address wallet;
        uint256 githubId; // numeric account id: usernames can be renamed and re-registered
        string username;
        uint8 score; // 0-100
        uint64 issuedAt;
        uint64 deadline;
    }

    struct Badge {
        uint256 githubId;
        string username;
        uint8 score;
        uint64 issuedAt;
    }

    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "Attestation(address wallet,uint256 githubId,string username,uint8 score,uint64 issuedAt,uint64 deadline)"
    );

    address public attestor;
    uint256 private _nextTokenId = 1; // 0 means "no badge" in the lookups below

    mapping(address wallet => uint256 tokenId) public badgeOf;
    mapping(uint256 githubId => uint256 tokenId) public badgeOfGithub;
    /// @dev Never cleared, even on burn, so a used attestation can't be replayed.
    mapping(uint256 githubId => uint64 issuedAt) public lastIssuedAt;
    mapping(uint256 tokenId => Badge) private _badges;

    event AttestorChanged(address indexed previous, address indexed current);
    event BadgeIssued(uint256 indexed tokenId, address indexed wallet, uint256 indexed githubId, uint8 score);
    event BadgeUpdated(uint256 indexed tokenId, uint8 score);
    /// @dev ERC-5192
    event Locked(uint256 tokenId);

    error ZeroAddress();
    error NotAttestedWallet();
    error AttestationExpired();
    error StaleAttestation();
    error InvalidScore();
    error InvalidUsername();
    error InvalidSignature();
    error GithubAlreadyLinked();
    error WalletAlreadyLinked();
    error NotBadgeOwner();
    error Soulbound();

    constructor(address initialOwner, address initialAttestor)
        ERC721("GitHub Reputation Badge", "GRB")
        EIP712("GitHubReputationBadge", "2")
        Ownable(initialOwner)
    {
        _setAttestor(initialAttestor);
    }

    /// @notice Mint a badge, or refresh the score on the one you already hold.
    function claim(Attestation calldata a, bytes calldata signature) external returns (uint256 tokenId) {
        if (a.wallet != msg.sender) revert NotAttestedWallet();
        if (block.timestamp > a.deadline) revert AttestationExpired();
        if (a.issuedAt <= lastIssuedAt[a.githubId]) revert StaleAttestation();
        if (a.score > 100) revert InvalidScore();
        _requireValidUsername(a.username);
        if (ECDSA.recover(hashAttestation(a), signature) != attestor) revert InvalidSignature();

        tokenId = badgeOf[msg.sender];
        uint256 githubToken = badgeOfGithub[a.githubId];
        if (tokenId != githubToken) {
            if (githubToken != 0) revert GithubAlreadyLinked();
            revert WalletAlreadyLinked();
        }

        lastIssuedAt[a.githubId] = a.issuedAt;

        if (tokenId == 0) {
            tokenId = _nextTokenId++;
            badgeOf[msg.sender] = tokenId;
            badgeOfGithub[a.githubId] = tokenId;
            _badges[tokenId] = Badge(a.githubId, a.username, a.score, a.issuedAt);
            // _mint, not _safeMint: no external callback, so no reentrancy surface.
            _mint(msg.sender, tokenId);
            emit Locked(tokenId);
            emit BadgeIssued(tokenId, msg.sender, a.githubId, a.score);
        } else {
            _badges[tokenId] = Badge(a.githubId, a.username, a.score, a.issuedAt);
            emit BadgeUpdated(tokenId, a.score);
        }
    }

    /// @notice Give up a badge, which unlinks the GitHub account so it can move to another wallet.
    function burn(uint256 tokenId) external {
        if (_requireOwned(tokenId) != msg.sender) revert NotBadgeOwner();
        delete badgeOf[msg.sender];
        delete badgeOfGithub[_badges[tokenId].githubId];
        delete _badges[tokenId];
        _burn(tokenId);
    }

    /// @notice Rotate the signing key. Outstanding attestations from the old key stop working.
    function setAttestor(address newAttestor) external onlyOwner {
        _setAttestor(newAttestor);
    }

    // ---------------------------------------------------------------- views

    function hasBadge(address wallet) external view returns (bool) {
        return badgeOf[wallet] != 0;
    }

    function badge(uint256 tokenId) external view returns (Badge memory) {
        _requireOwned(tokenId);
        return _badges[tokenId];
    }

    function tierOf(uint8 score) public pure returns (string memory) {
        if (score >= 85) return "Platinum";
        if (score >= 70) return "Gold";
        if (score >= 50) return "Silver";
        return "Bronze";
    }

    function hashAttestation(Attestation calldata a) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    ATTESTATION_TYPEHASH,
                    a.wallet,
                    a.githubId,
                    keccak256(bytes(a.username)),
                    a.score,
                    a.issuedAt,
                    a.deadline
                )
            )
        );
    }

    /// @notice ERC-5192: every badge is permanently locked.
    function locked(uint256 tokenId) external view returns (bool) {
        _requireOwned(tokenId);
        return true;
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == 0xb45a3c0e || super.supportsInterface(interfaceId);
    }

    /// @notice Metadata and image are generated on-chain, so no server or IPFS pin can lose them.
    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        Badge memory b = _badges[tokenId];
        string memory tier = tierOf(b.score);
        string memory score = uint256(b.score).toString();
        string memory image = Base64.encode(bytes(_svg(b.username, tier, score)));

        return string.concat(
            "data:application/json;base64,",
            Base64.encode(
                bytes(
                    string.concat(
                        '{"name":"GitHub Reputation: ',
                        b.username,
                        '","description":"Non-transferable badge scoring a GitHub account.","image":"data:image/svg+xml;base64,',
                        image,
                        '","attributes":[{"trait_type":"Tier","value":"',
                        tier,
                        '"},{"trait_type":"Score","value":',
                        score,
                        "}]}"
                    )
                )
            )
        );
    }

    // ------------------------------------------------------------- internals

    /// @dev Allow mint (from 0) and burn (to 0), reject every transfer.
    function _update(address to, uint256 tokenId, address auth) internal override returns (address from) {
        from = super._update(to, tokenId, auth);
        if (from != address(0) && to != address(0)) revert Soulbound();
    }

    function _setAttestor(address newAttestor) private {
        if (newAttestor == address(0)) revert ZeroAddress();
        emit AttestorChanged(attestor, newAttestor);
        attestor = newAttestor;
    }

    /// @dev Usernames are written into JSON and SVG, so only GitHub's own charset gets through.
    function _requireValidUsername(string calldata username) private pure {
        bytes calldata u = bytes(username);
        if (u.length == 0 || u.length > 39) revert InvalidUsername();
        for (uint256 i = 0; i < u.length; ++i) {
            bytes1 c = u[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c == "-";
            if (!ok) revert InvalidUsername();
        }
    }

    function _svg(string memory username, string memory tier, string memory score)
        private
        pure
        returns (string memory)
    {
        return string.concat(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 400"><rect width="400" height="400" fill="#0a192f"/>',
            '<rect x="16" y="16" width="368" height="368" fill="none" stroke="#54d5bb" stroke-width="2"/>',
            '<g fill="#ccc" font-family="monospace"><text x="40" y="70" font-size="16">GITHUB REPUTATION</text>',
            '<text x="40" y="230" font-size="120" fill="#54d5bb">',
            score,
            '</text><text x="40" y="280" font-size="28">',
            tier,
            '</text><text x="40" y="350" font-size="16" textLength="',
            bytes(username).length > 32 ? "320" : (bytes(username).length * 10).toString(),
            '" lengthAdjust="spacingAndGlyphs">',
            username,
            "</text></g></svg>"
        );
    }
}
