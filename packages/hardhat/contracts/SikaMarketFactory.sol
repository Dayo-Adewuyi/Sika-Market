// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Factory for deploying confidential financial instruments
/// @notice Creates SikaInstrument contracts with role-based access control and compliance features
/// @dev Uses CREATE opcode for deterministic addressing based on nonce

import "./SikaInstrument.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";

contract SikaMarketFactory is AccessControl {
    bytes32 public constant DEPLOYER_ROLE = keccak256("DEPLOYER_ROLE");

    /// @dev Symbol => contract address registry to prevent duplicate symbols
    mapping(string => address) public instrumentBySymbol;
    
    /// @notice Emitted when a new instrument is deployed
    /// @param symbol The unique symbol of the instrument
    /// @param instrument Address of the deployed SikaInstrument contract
    /// @param name Human-readable name of the instrument
    /// @param uri Metadata URI (IPFS/HTTP) containing instrument details
    event InstrumentDeployed(string indexed symbol, address instrument, string name, string uri);

    /// @notice Initialize the factory with role assignments
    /// @param admin Address granted DEFAULT_ADMIN_ROLE (can manage all roles)
    /// @param deployer Address granted DEPLOYER_ROLE (can deploy instruments)
    constructor(address admin, address deployer) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(DEPLOYER_ROLE, deployer);
    }

    /// @notice Deploy a new confidential financial instrument
    /// @dev Reverts if symbol already exists or if any address is zero
    /// @param name_ Human-readable name (e.g., "Sika T-Bill 91D 2025Q4")
    /// @param symbol_ Unique symbol identifier (e.g., "TBILL_91D_2025Q4")
    /// @param tokenURI_ Metadata URI containing instrument specifications
    /// @param issuer Address granted ISSUER_ROLE (can mint/burn tokens)
    /// @param freezer Address granted FREEZER_ROLE (can freeze accounts)
    /// @param kycAdmin Address granted COMPLIANCE_ROLE (can block/unblock users)
    /// @return inst Address of the deployed SikaInstrument contract
    function deployInstrument(
        string calldata name_,
        string calldata symbol_,
        string calldata tokenURI_,
        address issuer,
        address freezer,
        address kycAdmin
    ) external onlyRole(DEPLOYER_ROLE) returns (address inst) {
        require(instrumentBySymbol[symbol_] == address(0), "Symbol exists");
        inst = address(new SikaInstrument(name_, symbol_, tokenURI_, msg.sender, issuer, freezer, kycAdmin));
        instrumentBySymbol[symbol_] = inst;
        emit InstrumentDeployed(symbol_, inst, name_, tokenURI_);
    }

    /// @notice Deploy the initial set of Sika market instruments
    /// @dev Deploys 6 instruments: 1 T-Bill + 5 synthetics (BTC, ETH, Gold, Oil, S&P500)
    /// @param issuer Address to receive ISSUER_ROLE on all deployed instruments
    /// @param freezer Address to receive FREEZER_ROLE on all deployed instruments  
    /// @param kycAdmin Address to receive COMPLIANCE_ROLE on all deployed instruments
    /// @param tBillURI Custom metadata URI for the T-Bill instrument
    function deployDefaultV1(
        address issuer,
        address freezer,
        address kycAdmin,
        string calldata tBillURI
    ) external onlyRole(DEPLOYER_ROLE) {
        this.deployInstrument("Sika T-Bill 91D 2025Q4", "TBILL_91D_2025Q4", tBillURI, issuer, freezer, kycAdmin);
        this.deployInstrument("Sika Synthetic BTC", "sBTC", "ipfs://sika/synth/btc.json", issuer, freezer, kycAdmin);
        this.deployInstrument("Sika Synthetic ETH", "sETH", "ipfs://sika/synth/eth.json", issuer, freezer, kycAdmin);
        this.deployInstrument("Sika Synthetic Gold", "sXAU", "ipfs://sika/synth/xau.json", issuer, freezer, kycAdmin);
        this.deployInstrument("Sika Synthetic Oil (WTI)", "sWTI", "ipfs://sika/synth/wti.json", issuer, freezer, kycAdmin);
        this.deployInstrument("Sika Synthetic S&P 500", "sSPY", "ipfs://sika/synth/spy.json", issuer, freezer, kycAdmin);
    }
}
