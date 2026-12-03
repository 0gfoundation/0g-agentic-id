// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ICloneMergeAuthorizer
/// @notice Optional extension of `ICloneAuthorizer`: decides whether a clone
///         may merge its source's later iData versions ("upstream updates").
///
///         The source owner's clone policy is the merge switch. `CloneGate`
///         reads it through `mergeAllowed(cloneAgentId)`, and the clone's
///         sealed runtime asks that view before it pulls a newer source
///         version. A clone whose owner is the source's current owner never
///         reaches the policy.
///
///         An authorizer announces this interface through ERC-165
///         (`supportsInterface(type(ICloneMergeAuthorizer).interfaceId)`).
///         For an authorizer without it, `CloneGate` falls back to
///         `canClone(sourceAgentId, cloneOwner, cloneOwner, "")`: whoever
///         may clone the source now may also receive its updates.
///
/// @dev Same rules as `canClone`: pure `view`, answers true/false, gains no
///      on-chain privilege. `CloneGate.mergeAllowed` turns a revert into a
///      deny (fail closed), so returning `false` is the deny path.
interface ICloneMergeAuthorizer {
    /// @notice Decide whether the clone may merge the source's newer versions.
    /// @param sourceAgentId  the clone's recorded source (`CloneGate.cloneSourceOf`)
    /// @param cloneAgentId   the clone asking for updates; lets a policy grant
    ///                       per clone instead of per owner
    /// @param cloneOwner     the clone's current owner
    /// @return allowed       whether the clone may merge
    function canMerge(uint256 sourceAgentId, uint256 cloneAgentId, address cloneOwner)
        external
        view
        returns (bool allowed);
}
