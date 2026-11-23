// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// Token di prova (6 decimali, come USDC) per simulare i pagamenti.
contract MockERC20 is ERC20 {
    constructor(string memory n, string memory s, address to, uint256 supply) ERC20(n, s) {
        _mint(to, supply);
    }
    function decimals() public pure override returns (uint8) { return 6; }
}
