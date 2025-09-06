// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SikaPortalUSDC (Base Sepolia)
//  USDC-based portal for deposits/withdrawals on Base.
//  A relayer mirrors mints/burns on fhEVM and signs EIP-712 receipts for withdrawals.
//  Upgrade path: make RELAYER_ROLE a multisig/committee.
//
//  Note: Set USDC to the Base Sepolia USDC test token you choose for dev.

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract SikaPortalUSDC is AccessControl, Pausable, ReentrancyGuard, EIP712 {
    using ECDSA for bytes32;
    using SafeERC20 for IERC20;

    bytes32 public constant RELAYER_ROLE  = keccak256("RELAYER_ROLE");
    bytes32 public constant TREASURER_ROLE = keccak256("TREASURER_ROLE");

    /// @dev EIP-712 typehash: signed by RELAYER after burn on fhEVM
    bytes32 public constant WITHDRAW_TYPEHASH =
        keccak256("Withdraw(address user,uint256 amount,uint256 nonce,bytes32 instrument,address portal,bytes32 fhevmTx)");

    IERC20 public immutable USDC;

    mapping(address => uint256) public nonces;

    event DepositReceived(address indexed user, uint256 amount, bytes32 indexed instrument, bytes32 note);
    event WithdrawCompleted(address indexed user, uint256 amount, bytes32 indexed instrument, bytes32 fhevmTx);
    event TreasurySweep(address indexed to, uint256 amount);

    constructor(address admin, address relayer, address treasurer, address usdc)
        EIP712("SikaPortalUSDC", "1")
    {
        require(usdc != address(0), "USDC required");
        USDC = IERC20(usdc);

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(RELAYER_ROLE, relayer);
        _grantRole(TREASURER_ROLE, treasurer);
    }

    // ----------------------------- USER FLOW ----------------------------------

    /// @notice Deposit USDC on Base intending to mint on fhEVM.
    /// @param instrument bytes32 tag (e.g., keccak256("TBILL_91D_2025Q4") or "sBTC")
    /// @param amount amount of USDC to escrow (user must approve first)
    /// @param note optional correlation id from client
    function deposit(bytes32 instrument, uint256 amount, bytes32 note)
        external
        whenNotPaused
        nonReentrant
    {
        require(amount > 0, "No amount");
        USDC.safeTransferFrom(msg.sender, address(this), amount);
        emit DepositReceived(msg.sender, amount, instrument, note);
    }

    /// @notice Complete a withdrawal with a relayer-signed receipt (after fhEVM burn).
    /// @param user beneficiary on Base
    /// @param amount USDC to release
    /// @param instrument instrument tag used above
    /// @param fhevmTx tx hash on fhEVM confirming burn
    /// @param signature EIP-712 signature by RELAYER_ROLE
    function completeWithdraw(
        address user,
        uint256 amount,
        bytes32 instrument,
        bytes32 fhevmTx,
        bytes calldata signature
    ) external whenNotPaused nonReentrant {
        uint256 nonce = nonces[user];
        bytes32 structHash = keccak256(abi.encode(
            WITHDRAW_TYPEHASH,
            user,
            amount,
            nonce,
            instrument,
            address(this),
            fhevmTx
        ));
        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = ECDSA.recover(digest, signature);
        require(hasRole(RELAYER_ROLE, signer), "Bad signer");

        nonces[user] = nonce + 1;
        USDC.safeTransfer(user, amount);
        emit WithdrawCompleted(user, amount, instrument, fhevmTx);
    }

    // ----------------------------- ADMIN --------------------------------------

    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }

    /// @notice Ops/emergency sweep of USDC (e.g., moving test funds)
    function sweep(address to, uint256 amount) external onlyRole(TREASURER_ROLE) nonReentrant {
        USDC.safeTransfer(to, amount);
        emit TreasurySweep(to, amount);
    }
}
