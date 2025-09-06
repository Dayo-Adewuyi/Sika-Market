// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SikaInstrument (Confidential, Blocklist Posture)
//  Encrypted balances/transfers + freezing + observer visibility.
//  KYC posture: BLOCKLIST (users allowed by default; only blocked are restricted)
//  @custom:security-contact security@sikamarket.africa

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import "@openzeppelin/confidential-contracts/token/ConfidentialFungibleToken.sol";

import {FHE, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";

contract SikaInstrument is
    ConfidentialFungibleToken,
    AccessControl,
    Pausable,
    ReentrancyGuard
{
    bytes32 public constant ISSUER_ROLE     = keccak256("ISSUER_ROLE");
    bytes32 public constant FREEZER_ROLE    = keccak256("FREEZER_ROLE");
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");

    // ---- Blocklist (users allowed by default; only blocked are restricted) ----
    // ---- Freezing functionality ----
    mapping(address => bool) private _frozen;
    mapping(address => bool) private _blocked;

    event Minted(address indexed to, euint64 amount);
    event Burned(address indexed from, euint64 amount);
    event UserBlocked(address indexed user, bool blocked);

    constructor(
        string memory name_,
        string memory symbol_,
        string memory tokenURI_,
        address admin,
        address issuer,
        address freezer,
        address compliance
    )
        ConfidentialFungibleToken(name_, symbol_, tokenURI_)
    {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ISSUER_ROLE, issuer);
        _grantRole(FREEZER_ROLE, freezer);
        _grantRole(COMPLIANCE_ROLE, compliance);
    }

    // --------------------------- COMPLIANCE (BLOCKLIST) -----------------------

    /// @notice Returns true if the account is allowed to transfer/receive.
    /// Blocklist posture: allowed unless explicitly blocked.
    function isUserAllowed(address account) public view returns (bool) {
        return !_blocked[account];
    }

    function blockUsers(address[] calldata accounts) external onlyRole(COMPLIANCE_ROLE) {
        for (uint256 i = 0; i < accounts.length; i++) {
            _blocked[accounts[i]] = true;
            emit UserBlocked(accounts[i], true);
        }
    }

    function unblockUsers(address[] calldata accounts) external onlyRole(COMPLIANCE_ROLE) {
        for (uint256 i = 0; i < accounts.length; i++) {
            _blocked[accounts[i]] = false;
            emit UserBlocked(accounts[i], false);
        }
    }

    // ------------------------------ ISSUER API --------------------------------

    /// @notice Mint using an encrypted amount provided by the issuer via fhEVM input proof.
    function mintConfidential(address to, externalEuint64 encryptedAmount, bytes calldata inputProof)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
        nonReentrant
    {
        require(isUserAllowed(to), "Recipient blocked");
        euint64 amt = FHE.fromExternal(encryptedAmount, inputProof);
        _mint(to, amt);
        emit Minted(to, amt);
    }

    /// @notice Burn using an encrypted amount (issuer only).
    function burnConfidential(address from, externalEuint64 encryptedAmount, bytes calldata inputProof)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
        nonReentrant
    {
        require(isUserAllowed(from), "Sender blocked");
        euint64 amt = FHE.fromExternal(encryptedAmount, inputProof);
        _burn(from, amt);
        emit Burned(from, amt);
    }

    // ------------------------------ FREEZING ----------------------------------

    /// @notice Freeze/unfreeze users (freezer role only)
    function freezeUsers(address[] calldata accounts) external onlyRole(FREEZER_ROLE) {
        for (uint256 i = 0; i < accounts.length; i++) {
            _frozen[accounts[i]] = true;
        }
    }

    function unfreezeUsers(address[] calldata accounts) external onlyRole(FREEZER_ROLE) {
        for (uint256 i = 0; i < accounts.length; i++) {
            _frozen[accounts[i]] = false;
        }
    }

    function isFrozen(address account) public view returns (bool) {
        return _frozen[account];
    }

    // --------------------------- ADMIN / LIFECYCLE ----------------------------

    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }

    // --------------------------- VIEW / METADATA ------------------------------

    // tokenURI is already inherited from ConfidentialFungibleToken

    // --------------------------- INTERNAL HOOKS -------------------------------

    function _update(address from, address to, euint64 amount)
        internal
        override
        whenNotPaused
        returns (euint64)
    {
        if (from != address(0)) {
            require(isUserAllowed(from), "Sender blocked");
            require(!isFrozen(from), "Sender frozen");
        }
        if (to != address(0)) {
            require(isUserAllowed(to), "Recipient blocked");
            require(!isFrozen(to), "Recipient frozen");
        }
        return super._update(from, to, amount);
    }

    function supportsInterface(bytes4 iid)
        public
        view
        override(AccessControl)
        returns (bool)
    {
        return super.supportsInterface(iid);
    }
}
