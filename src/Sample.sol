// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// KRNL Imports
import {KRNL, KrnlPayload, KernelResponse} from "./KRNL.sol";

// OpenZeppelin Imports for our NFT
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/token/ERC721/extensions/ERC721URIStorage.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

// The contract is now named "Sample" to match what the KRNL CLI expects
contract Sample is KRNL, ERC721, ERC721URIStorage {
    // Starts at 1: _userBadges uses 0 for "no badge", so id 0 let the first user mint again.
    uint256 private _nextTokenId = 1;
    mapping(address => uint256) private _userBadges;

    event ReputationCheckRequested(address indexed user, string githubUsername);

    constructor(address _tokenAuthorityPublicKey)
        KRNL(_tokenAuthorityPublicKey)
        ERC721("GitHub Reputation Badge", "GRB") // NFT Name and Symbol
    {}

    function requestReputationCheck(string calldata githubUsername) external {
        require(_userBadges[msg.sender] == 0, "Badge already minted for this address");
        emit ReputationCheckRequested(msg.sender, githubUsername);
    }

    function fulfillAndMint(
        KrnlPayload memory krnlPayload,
        address user
    )
        external
        onlyAuthorized(krnlPayload, abi.encode(user))
    {
        require(_userBadges[user] == 0, "Badge already exists for this user");

        KernelResponse[] memory kernelResponses = abi.decode(krnlPayload.kernelResponses, (KernelResponse[]));
        
        // === FIX: Renamed variable to avoid shadowing ===
        string memory _tokenURI;

        for (uint i = 0; i < kernelResponses.length; i++) {
            // Use YOUR kernel ID
            if (kernelResponses[i].kernelId == 1465) {
                _tokenURI = abi.decode(kernelResponses[i].result, (string));
                break;
            }
        }

        require(bytes(_tokenURI).length > 0, "Could not get tokenURI from kernel response");
        
        uint256 tokenId = _nextTokenId;
        _nextTokenId++;
        
        _userBadges[user] = tokenId;
        _safeMint(user, tokenId);
        _setTokenURI(tokenId, _tokenURI);
    }

    function hasBadge(address user) external view returns (bool) {
        return _userBadges[user] != 0;
    }

    // --- OVERRIDE FUNCTIONS TO FIX INHERITANCE CONFLICTS ---

    function tokenURI(uint256 tokenId)
        public
        view
        override(ERC721, ERC721URIStorage)
        returns (string memory)
    {
        return super.tokenURI(tokenId);
    }

    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC721, ERC721URIStorage)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
