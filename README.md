# Bounty #316 — Anonymous Membership Proofs

**Allowlists, Voter Rolls & Whitelists on Compact**

---

## Table of Contents

1. [Introduction](#introduction)
2. [Core Concepts](#core-concepts)
   - [2.1 What Are Anonymous Membership Proofs?](#21-what-are-anonymous-membership-proofs)
   - [2.2 Why Merkle Trees?](#22-why-merkle-trees)
   - [2.3 Privacy Properties](#23-privacy-properties)
3. [Architecture Overview](#architecture-overview)
   - [3.1 High-Level Design](#31-high-level-design)
   - [3.2 Roles & Actors](#32-roles--actors)
   - [3.3 Lifecycle of a Membership](#33-lifecycle-of-a-membership)
4. [Compact Contract: `anonymous-membership.compact`](#4-compact-contract-anonymous-membershipcompact)
   - [4.1 State Variables](#41-state-variables)
   - [4.2 Adding Members — `addMember`](#42-adding-members--addmember)
   - [4.3 Removing Members — `removeMember`](#43-removing-members--removemember)
   - [4.4 Verifying Membership — `verifyMembership`](#44-verifying-membership--verifymembership)
   - [4.5 Batch Operations](#45-batch-operations)
   - [4.6 Nullifier-Based Double-Use Protection](#46-nullifier-based-double-use-protection)
5. [Zero-Knowledge Proof Generation (Off-Chain)](#5-zero-knowledge-proof-generation-off-chain)
   - [5.1 Prover Workflow](#51-prover-workflow)
   - [5.2 Witness Construction](#52-witness-construction)
   - [5.3 Proof Data Structures](#53-proof-data-structures)
6. [Use Cases](#6-use-cases)
   - [6.1 Anonymous Voting](#61-anonymous-voting)
   - [6.2 Token-Gated Access](#62-token-gated-access)
   - [6.3 Permissioned DAO Membership](#63-permissioned-dao-membership)
   - [6.4 Private Airdrop Claims](#64-private-airdrop-claims)
7. [Revocation & Update Mechanisms](#7-revocation--update-mechanisms)
   - [7.1 Root Replacement (Hard Revocation)](#71-root-replacement-hard-revocation)
   - [7.2 Nullifier-Based Revocation (Soft Revocation)](#72-nullifier-based-revocation-soft-revocation)
   - [7.3 Sparse Merkle Tree for Efficient Updates](#73-sparse-merkle-tree-for-efficient-updates)
8. [Security Considerations](#8-security-considerations)
   - [8.1 Front-Running](#81-front-running)
   - [8.2 Sybil Resistance](#82-sybil-resistance)
   - [8.3 Root Staleness](#83-root-staleness)
   - [8.4 Denial of Service](#84-denial-of-service)
9. [Deployment Guide](#9-deployment-guide)
   - [9.1 Prerequisites](#91-prerequisites)
   - [9.2 Deploying the Contract](#92-deploying-the-contract)
   - [9.3 Generating the First Merkle Root](#93-generating-the-first-merkle-root)
   - [9.4 Integration Checklist](#94-integration-checklist)
10. [Conclusion & Next Steps](#10-conclusion--next-steps)

---

## 1. Introduction

Anonymous membership proofs allow a user to prove they belong to a group — such as a whitelist, voter roll, or permission list — **without revealing which specific member they are**. This primitive is a cornerstone of privacy-preserving applications in decentralized finance (DeFi), governance, and access control.

Bounty #316 explores how to implement these proofs using **Compact**, a privacy-focused smart contract language designed for zero-knowledge (ZK) applications. The reference implementation targets a fixed-size Merkle tree with 32-bit indices (supporting up to ~4 billion members), on-chain root storage, and off-chain witness generation.

By the end of this tutorial you will understand:

- How Merkle trees enable anonymous set membership.
- How to write a Compact contract that stores a Merkle root and verifies ZK proofs.
- How revocation and update mechanics work without breaking privacy.
- How to integrate anonymous membership into voting, access control, and token distributions.

---

## 2. Core Concepts

### 2.1 What Are Anonymous Membership Proofs?

A standard membership proof answers the question: *"Is this person on the list?"* An **anonymous** membership proof answers the question: *"Is this person on the list — but I won't tell you which one?"*

The distinction matters for privacy. In a public whitelist, anyone can see the full list and correlate members to actions. With anonymous membership proofs:

- A user generates a **zero-knowledge proof** attesting: *"I know a secret (my leaf data) whose hash appears at some position in the Merkle tree whose root is R."*
- The verifier (on-chain contract) checks the proof against the stored root `R`.
- The proof reveals **nothing** about the leaf's position or the data itself.

### 2.2 Why Merkle Trees?

Merkle trees are the natural structure for this task:

| Property | Benefit |
|---|---|
| **Logarithmic proof size** | A membership proof is just O(log n) hashes (typically 20–32 for realistic sets). |
| **Constant verification** | Verifying a Merkle proof requires O(log n) hashes — cheap on-chain. |
| **Incremental updates** | Adding or removing a leaf only requires updating O(log n) nodes. |
| **Public verifiability** | Anyone can reconstruct the root from the leaf and proof path. |

We use a **binary Merkle tree** with **Poseidon hash** (ZK-friendly, low constraint count). Leaves are `poseidon(leaf_index || user_data)`. Internal nodes are `poseidon(left_child || right_child)`.

### 2.3 Privacy Properties

- **Soundness:** A non-member cannot forge a valid proof (negligible probability).
- **Completeness:** Every legitimate member can generate a valid proof.
- **Zero-knowledge:** The proof leaks no information about the leaf index, the leaf data, or any intermediate node beyond what is implied by the root.
- **Unlinkability:** Two proofs from the same member cannot be linked (achieved via nullifiers or randomization).

---

## 3. Architecture Overview

### 3.1 High-Level Design

```
                   ┌─────────────────────┐
                   │   Off-Chain World    │
                   │                      │
  Member ────────► │  Build Merkle Tree   │
                   │  Generate ZK Proof   │
                   │  (Leaf Index, Path)  │
                   └──────────┬───────────┘
                              │ proof + public inputs
                              ▼
                   ┌─────────────────────┐
                   │   On-Chain Compact   │
                   │   Contract           │
                   │                      │
                   │  storedMerkleRoot ───┤
                   │  verifyMembership()  │
                   │  ─► accepts/rejects  │
                   └─────────────────────┘
```

The Merkle tree is maintained **off-chain** by a trusted operator (or via a distributed committee). The on-chain contract stores only the **current Merkle root** plus a **nullifier set** to prevent double-use.

### 3.2 Roles & Actors

| Role | Responsibility |
|---|---|
| **Admin** | Adds and removes members from the off-chain tree; publishes updated Merkle root on-chain. |
| **Member** | Generates ZK proofs of membership without revealing identity. |
| **Verifier** | The on-chain Compact contract that checks proofs against the stored root. |
| **Relayer** (optional) | Submits proofs on behalf of members to hide IP address / gas payments. |

### 3.3 Lifecycle of a Membership

1. **Registration:** Admin adds a member's public key (or identity commitment) to the Merkle tree. A new root is computed and posted on-chain.
2. **Proving:** The member, knowing their leaf index and the full tree, generates a ZK proof.
3. **Verification:** The member (or a relayer) submits the proof to the contract. The contract verifies it against the current root.
4. **Revocation:** Admin removes the leaf and posts a new root. Old proofs become invalid.
5. **Rotation:** A member can rotate their secret by requesting a new leaf insertion and nullifying the old one.

---

## 4. Compact Contract: `anonymous-membership.compact`

The full source is in `contracts/anonymous-membership.compact`. Below we walk through every section.

### 4.1 State Variables

```rust
// File: contracts/anonymous-membership.compact

// Merkle tree depth (supports 2^20 ≈ 1M members)
const TREE_DEPTH: u32 = 20;

// The singleton state for the membership contract.
state {
    // Current Merkle root of the member set
    merkle_root: field;
    // Nullifier set — prevents double-use of a proof
    nullifiers: Map<field, bool>;
    // Admin address (can update root)
    admin: address;
}
```

`merkle_root` is the only tree data stored on-chain. The `nullifiers` mapping tracks used proofs so the same proof cannot be submitted twice. `admin` is the address authorized to update the tree.

### 4.2 Adding Members — `addMember`

```rust
@public
def addMember(new_root: field) {
    // Only the admin can update the root
    assert caller() == self.admin, "Not authorized";
    
    // In production, the admin should verify that the new root
    // corresponds to the old root with one leaf added.
    // This can be enforced via a ZK proof or by requiring
    // a simple Merkle inclusion proof of the old root.
    
    self.merkle_root = new_root;
}
```

**Design Note:** For simplicity, the `addMember` function accepts a new root directly. A production contract should also accept a Merkle proof showing that the previous root transitions to the new root via a valid insertion, preventing the admin from arbitrarily replacing the set.

### 4.3 Removing Members — `removeMember`

```rust
@public
def removeMember(new_root: field) {
    assert caller() == self.admin, "Not authorized";
    self.merkle_root = new_root;
}
```

Removal works identically to addition from the contract's perspective: the admin computes a new root with the member's leaf zeroed out (or replaced with a null placeholder) and posts it.

### 4.4 Verifying Membership — `verifyMembership`

```rust
@public
def verifyMembership(
    proof: Proof,       // ZK proof from the off-chain prover
    public_inputs: [field; 2]  // [merkle_root, nullifier]
) -> bool {
    // Verify the zk-SNARK proof
    let valid = verify(proof, public_inputs);
    assert valid == true, "Invalid proof";
    
    // Check that the nullifier hasn't been used
    assert self.nullifiers[public_inputs[1]] == false, "Already used";
    
    // Mark the nullifier as used
    self.nullifiers[public_inputs[1]] = true;
    
    return true;
}
```

The public inputs are:
1. `merkle_root` — the current root the prover is claiming membership under.
2. `nullifier` — a unique value derived from the member's secret; prevents double-use.

### 4.5 Batch Operations

For large sets, batch operations reduce gas costs:

```rust
@public
def batchUpdateRoot(new_roots: [field; 10]) {
    assert caller() == self.admin, "Not authorized";
    // Batch updates are useful when adding many members at once
    for i in 0..10 {
        // In practice, you'd verify incremental Merkle proofs
        self.merkle_root = new_roots[i];
    }
}
```

### 4.6 Nullifier-Based Double-Use Protection

The nullifier is computed off-chain as:

```
nullifier = poseidon(member_secret || leaf_index || action_id)
```

This binds the nullifier to:
- The member's secret (only they can derive it).
- The leaf index (prevents reusing the same secret for different leaves).
- An action ID (allows the same member to prove membership for different purposes without linking).

Because the nullifier is a **public input** to the ZK proof, the prover must know `member_secret` to compute it. The contract only sees the nullifier, not the secret.

---

## 5. Zero-Knowledge Proof Generation (Off-Chain)

### 5.1 Prover Workflow

The off-chain prover (implemented in Rust, Circom, or a ZK DSL) follows these steps:

1. **Fetch the current Merkle root** from the on-chain contract.
2. **Fetch the full Merkle tree** (or the branch for the member's leaf).
3. **Compute the nullifier** from the member's secret and leaf index.
4. **Build the witness:**
   - Private: `member_secret`, `leaf_index`, `merkle_path[]`
   - Public: `merkle_root`, `nullifier`
5. **Prove** that:
   - `leaf_hash = poseidon(leaf_index || member_secret)`
   - `root = compute_root(leaf_hash, merkle_path)`
   - `nullifier = poseidon(member_secret || leaf_index || action_id)`
6. **Output** the proof and public inputs.

### 5.2 Witness Construction

The critical ZK circuit constraints ensure the prover cannot cheat:

```
Circuit: ProveMembership

Private inputs:
  - member_secret (field)
  - leaf_index    (u32)
  - merkle_path   ([field; TREE_DEPTH])

Public inputs:
  - merkle_root   (field)
  - nullifier     (field)

Constraints:
  1. leaf_hash = poseidon(leaf_index, member_secret)
  2. current_hash = leaf_hash
  3. for i in 0..TREE_DEPTH:
       sibling = merkle_path[i]
       bit = (leaf_index >> i) & 1
       if bit == 0:
         current_hash = poseidon(current_hash, sibling)
       else:
         current_hash = poseidon(sibling, current_hash)
  4. assert current_hash == merkle_root
  5. nullifier = poseidon(member_secret, leaf_index, ACTION_ID)
```

### 5.3 Proof Data Structures

```json
{
  "proof": {
    "pi_a": ["0x...", "0x..."],
    "pi_b": [["0x...", "0x..."], ["0x...", "0x..."]],
    "pi_c": ["0x...", "0x..."],
    "protocol": "groth16"
  },
  "public_inputs": {
    "merkle_root": "0x1234...",
    "nullifier": "0xabcd..."
  }
}
```

---

## 6. Use Cases

### 6.1 Anonymous Voting

In a DAO or election, only verified members should be able to vote — but votes should not be linkable to identities.

```
1. Voter generates a membership proof proving they are on the voter roll.
2. Voter casts their vote, attaching the proof.
3. Contract verifies the proof, records the vote, and marks the nullifier.
4. Each voter can vote only once (nullifier prevents replay).
```

The vote itself is also committed to within the ZK proof, binding the vote to the membership without revealing the voter.

### 6.2 Token-Gated Access

A website or dApp wants to grant access only to holders of a particular NFT or token — but doesn't want to track who visits.

```
1. The site publishes a Merkle tree of all valid token holders.
2. When a user visits, they generate a ZK proof of membership.
3. The site's backend (or a smart contract) verifies the proof.
4. Access is granted without the site learning the user's address.
```

### 6.3 Permissioned DAO Membership

A DAO requires members to be approved (e.g., KYC'd or voted in) but wants members to interact pseudonymously afterward.

```
1. The DAO admin adds approved addresses to the Merkle tree.
2. Members participate in proposals, discussions, and votes using ZK proofs.
3. No one can determine which specific member performed an action.
```

### 6.4 Private Airdrop Claims

A project wants to airdrop tokens to a specific list of recipients without revealing the list or who claimed.

```
1. Build a Merkle tree of eligible recipient addresses.
2. Each recipient generates a proof and submits it to the claim contract.
3. The contract releases tokens only if the proof is valid and the nullifier is fresh.
4. Observers cannot determine which address claimed.
```

---

## 7. Revocation & Update Mechanisms

### 7.1 Root Replacement (Hard Revocation)

The simplest revocation: the admin replaces the entire root.

```rust
@public
def revokeAll() {
    assert caller() == self.admin, "Not authorized";
    self.merkle_root = 0;  // Empty tree
    // All existing proofs become invalid
}
```

**Pros:** Simple, cheap.
**Cons:** Removes all members, not just one. Requires re-adding remaining members.

### 7.2 Nullifier-Based Revocation (Soft Revocation)

Instead of changing the tree, the admin adds a specific nullifier to a "revoked nullifiers" set:

```rust
state {
    merkle_root: field;
    nullifiers: Map<field, bool>;
    revoked_nullifiers: Map<field, bool>;  // New
}

@public
def revokeMember(member_nullifier: field) {
    assert caller() == self.admin, "Not authorized";
    self.revoked_nullifiers[member_nullifier] = true;
}
```

The verify function also checks `revoked_nullifiers`:

```rust
assert self.revoked_nullifiers[public_inputs[1]] == false, "Revoked";
```

**Pros:** Revokes a single member without recomputing the Merkle tree.
**Cons:** The admin learns which nullifier belongs to which member (partially breaks anonymity from admin's perspective). The revoked member set grows linearly.

### 7.3 Sparse Merkle Tree for Efficient Updates

A **sparse Merkle tree** (SMT) allows efficient inclusion and exclusion proofs with the same root. Each leaf index maps to a fixed position; empty leaves have a default value (e.g., `0`).

```
Properties of SMT:
- Inclusion proof: proves a leaf has a non-default value at a given index.
- Exclusion proof: proves a leaf has the default value (i.e., not a member).
- Update: change one leaf, recompute O(log n) hashes.
```

With an SMT, removing a member means setting their leaf to `0` and updating the root. The contract doesn't need to distinguish between "never added" and "removed" — both produce failed proofs.

To allow re-adding a previously removed member, use a **nonce** per leaf:

```
leaf_hash = poseidon(leaf_index || member_secret || nonce)
```

A removed member can rejoin with a fresh `nonce`, producing a new leaf hash at a different position (or the same position with the new nonce).

---

## 8. Security Considerations

### 8.1 Front-Running

If an admin changes the root between when a member generates a proof and when they submit it, the proof becomes invalid. Mitigations:

- **Snapshot roots:** Members prove against a specific root hash, not the current one. The contract stores a history of recent roots.
- **Timelock:** Root updates have a delay, giving members time to use their proofs.

### 8.2 Sybil Resistance

Anonymous membership proofs prevent linking actions to identities, but they do not prevent **sybil attacks** where one person creates many memberships. Sybil resistance must be handled at the registration layer:

- Require proof of personhood (e.g., World ID, Proof of Humanity).
- Require a minimal token balance.
- Require a one-time GitHub/Twitter verification.

### 8.3 Root Staleness

A member might use a very old root (before they were removed) to generate a valid proof. Mitigations:

- Accept proofs only against the **latest root** or roots from the last N blocks.
- Use epoch-based roots where each epoch has a deadline.

### 8.4 Denial of Service

An attacker can spam `verifyMembership` with invalid proofs, wasting gas. Mitigations:

- Require a small fee per verification.
- Rate-limit by address.
- Use a relayer network with proof aggregation.

---

## 9. Deployment Guide

### 9.1 Prerequisites

- **Compact CLI** (`compactc`): Install from [compact-lang.com/install](https://compact-lang.com/install)
- **Node.js 18+** (for integration tests)
- **ZK proving system** (e.g., Circom + snarkjs, or a Rust-based prover)

### 9.2 Deploying the Contract

```bash
# Compile the Compact contract
compactc compile contracts/anonymous-membership.compact

# Deploy (example using Compact's deploy tool)
compactc deploy --network goerli \
    --contract contracts/anonymous-membership.compact \
    --args "admin_address=<YOUR_ADDRESS>"
```

### 9.3 Generating the First Merkle Root

```python
# Example Python script to generate the initial Merkle tree
import hashlib

def poseidon_hash(left, right):
    # In production: use the actual Poseidon hash implementation
    return hashlib.sha256((str(left) + str(right)).encode()).hexdigest()

def build_merkle_tree(leaves):
    tree = [leaves]
    while len(tree[-1]) > 1:
        level = []
        for i in range(0, len(tree[-1]), 2):
            if i + 1 < len(tree[-1]):
                level.append(poseidon_hash(tree[-1][i], tree[-1][i + 1]))
            else:
                level.append(tree[-1][i])
        tree.append(level)
    return tree

initial_members = [
    "0xabc...",  # member 1's public key
    "0xdef...",  # member 2's public key
]

leaf_hashes = [poseidon_hash(i, m) for i, m in enumerate(initial_members)]
tree = build_merkle_tree(leaf_hashes)
root = tree[-1][0]
print(f"Initial Merkle Root: {root}")
```

### 9.4 Integration Checklist

- [ ] Contract deploys successfully with initial root.
- [ ] Admin can update root via `addMember` / `removeMember`.
- [ ] Members can generate valid proofs off-chain.
- [ ] On-chain verification accepts valid proofs and rejects invalid ones.
- [ ] Nullifier mechanism prevents double-use.
- [ ] Revocation works (both hard and soft).
- [ ] Gas costs are within acceptable limits.
- [ ] Integration tests cover happy path and edge cases (empty tree, removed member, re-added member).

---

## 10. Conclusion & Next Steps

Anonymous membership proofs are a powerful primitive for privacy-preserving applications. This tutorial covered:

- The theory of Merkle-tree-based anonymous sets.
- A complete Compact smart contract for on-chain verification.
- Off-chain proof generation with ZK circuits.
- Use cases from voting to airdrops.
- Revocation strategies and security best practices.

**Next Steps for Bounty #316:**

1. **Productionize the contract** — add Merkle proof verification on-chain instead of trusting the admin's root.
2. **Implement the ZK circuit** in Circom or a Rust-based framework, with benchmarked proving times.
3. **Add support for rate-limiting** (e.g., one proof per member per epoch).
4. **Write a relayer** that accepts proofs and submits them to the contract, hiding the member's IP.
5. **Extend to Sparse Merkle Trees** for O(1) insertion and deletion without full tree recomputation.

---

## References

- [Compact Language Documentation](https://compact-lang.com/docs)
- [Poseidon Hash: ZK-Friendly Hash Function](https://eprint.iacr.org/2019/458)
- [Semaphore: Zero-Knowledge Group Membership](https://semaphore.appliedzkp.org)
- [Sparse Merkle Trees Explained](https://medium.com/coinmonks/merkle-tree-introduction-9cfe97e08973)
- [Groth16 zk-SNARKs](https://eprint.iacr.org/2016/260)

---

*Bounty #316 — Anonymous Membership Proofs. Built with Compact. May 2026.*
