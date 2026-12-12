@title Adaptive Arity and Tree Migration in Hybrid TreeKEM
@authors Mohammadreza Parsania and Hamid Mala
@affiliation Faculty of Computer Engineering, University of Isfahan, Isfahan, Iran

@abstract
Hybrid key establishment combines classical and post-quantum cryptography to reduce reliance on either component alone during the transition to quantum-resistant communication. Messaging Layer Security (MLS) is a protocol that establishes shared keys for end-to-end encrypted group communication. Its TreeKEM mechanism updates these keys as group membership changes. Combining classical and post-quantum cryptography increases the amount of data transmitted during these key updates. We propose a migration mechanism that changes the number of children per internal node from two to four and considers a later change to eight. During a transition, members use some keys from the old tree to encrypt the secret values needed to establish keys in the new tree. Subsequent updates establish additional internal keys, and a communication-cost criterion determines when to discard the old tree. For a balanced tree with all required internal keys available, our analysis estimates that changing from two to four children at 129 members reduces the public-key and encapsulation data per update by 44.9%, from 12,672 to 6,976 bytes. These figures exclude other message fields. In the 1,024-member example, the first update in the new four-ary tree encrypts separately for each of the other 1,023 members and costs more than a binary-tree update. Eleven subsequent updates offset this extra cost, assuming each immediately achieves the lower cost of a fully populated four-ary tree. The security evaluation explains why retaining old keys can delay recovery after compromise and states the assumptions behind the security argument.

@keywords TreeKEM; Messaging Layer Security; hybrid key establishment; multi-recipient KEM; adaptive tree arity; tree migration; post-quantum cryptography

# Introduction

Group key exchange allows the members of a messaging group to establish the shared secrets needed to protect their communication. When members join or leave, the group must update these secrets so that new members cannot read earlier messages and removed members cannot read later ones. Efficient updates matter when groups are large or their membership changes frequently [1].

Messaging Layer Security (MLS) provides asynchronous key establishment for dynamic groups [1]. Its TreeKEM mechanism represents members as leaves of a binary tree. The tree records the public encryption keys assigned to its nodes. A shared internal private key allows several members of a subtree to decrypt the same update.

An MLS group progresses through numbered epochs. In each epoch, a fixed set of authenticated members shares an epoch secret from which they derive keys to protect their messages [1]. A member called the committer sends an authenticated control message, called a Commit, to start the next epoch. It applies proposed changes, such as adding or removing a member or updating a key [1]. When it includes an update path, the Commit carries fresh public keys and encrypted path secrets. These secrets are derived from fresh randomness chosen by the committer and determine updated node keys and a fresh contribution to the next epoch's secrets. This supports post-compromise security (PCS), meaning recovery after earlier key exposure, provided the attacker can no longer access the affected member's current state and cannot recover the fresh secrets [1].

A key encapsulation mechanism (KEM) lets a sender use a recipient's public key to generate a shared secret and a ciphertext; the recipient recovers that secret using its private key [11]. A multi-recipient KEM (mKEM) establishes the same secret with several recipients while sharing part of the ciphertext [2]. This can reduce the communication needed to encrypt a path secret for several subtrees. An IETF draft proposes MLS cipher suites that combine classical and post-quantum key establishment [6]. Here, hybrid TreeKEM refers to a TreeKEM construction in which each usable node carries both classical and post-quantum key material. Publishing both public keys and transmitting both encapsulation components increases the communication cost of a key update.

Alwen et al. study mKyber, a post-quantum mKEM, in TreeKEM and in a variant with more than two children per internal node [2]. A larger number of children reduces tree depth, so an update publishes fewer node public keys and fewer common ciphertext components. It also increases the number of sibling subtrees that must receive a secret at each level. Because mKyber shares a large ciphertext component, the reduction in depth can outweigh the cost of these additional recipients. Keeping a binary tree can therefore require more communication for the parameter sets considered here. Chevalier et al. also show that the best tree degree depends on the cryptographic parameter set. In their analysis, binary trees are preferable with classical algorithms, while ternary trees are generally more efficient with post-quantum algorithms. By improving how the tree grows and selecting a suitable degree, they reduce TreeKEM communication by 5-10% for the parameter sets studied [3].

These results motivate changing the tree degree as the group grows. The transition itself, however, has a cost. The new internal nodes initially lack shared keys, and rebuilding every internal key immediately can require many separate encryptions. The problem addressed in this paper is how to change the tree degree while distributing the required secrets during this initial period, and how to decide when the old tree can be discarded.

We retain the old tree temporarily while establishing a new tree. Only the new tree determines the fresh contribution used to derive the group's next keys. If a required internal key in the new tree is unavailable, the sender encrypts the path secret using suitable nodes of the old tree, or separately for individual current members. A retained node may be used only if its key is authenticated, its intended recipients possess the private key, and removed members cannot use it to obtain the new secret. Later Commit messages establish more internal keys in the new tree.

## Our Contribution

We propose a migration mechanism for hybrid TreeKEM that combines an increase in tree degree with gradual establishment of internal keys. It specifies how members agree on the new tree, use keys from the old tree to distribute new path secrets, and eventually discard the old tree. The retirement rule measures each tree's savings relative to encrypting separately for individual members, normalized against a fully populated target tree. The old tree is discarded when the new tree provides sufficient savings or when the old tree provides too little saving, according to stated thresholds.

We evaluate the communication costs of transmitting public keys and KEM ciphertexts, including the initial transition cost and the number of subsequent updates needed to offset it under explicit assumptions. The examples show a 44.9% reduction in these components for a four-ary tree at 129 members, while the 1,024-member transition example requires eleven further updates to offset its initial extra cost if each immediately achieves the cost of a fully populated four-ary tree. Our security analysis examines recipient selection and retention of old keys. If the committer uses a public key from the old tree to encrypt a fresh path secret, an attacker who copied the matching private key can recover that secret. The retirement thresholds measure communication savings, so meeting them gives no assurance that the attacker has lost access to fresh path secrets. A complete computational proof for the migration protocol remains future work.

## Paper Organisation

Section 2 reviews standard TreeKEM in Section 2.1 and then discusses hybrid key establishment and related work. Section 3 specifies the group state, key derivation, and path secret encryption for the proposed hybrid TreeKEM scheme. Section 4 presents the proposed migration mechanism. Section 5 analyzes the security of the proposed mechanism. Section 6 evaluates communication and storage costs. Section 7 discusses limitations and future work, and Section 8 concludes the paper.

# Background and related work

We first review how TreeKEM distributes path secrets in MLS and how related proposals combine classical and post-quantum key establishment. We then discuss how multi-recipient encryption and tree degree affect communication costs and which security guarantees for KEMs and their combiners inform our analysis.

## TreeKEM in MLS

An MLS ratchet tree is binary, and each member occupies a leaf. The tree records public keys, and members hold the private keys available to them for their own leaf and the nodes above it. When a member updates the tree through a Commit, it generates a fresh key pair for its leaf and samples a fresh path secret for the first parent it updates. From that secret, it derives the path secrets toward the root and uses them to generate new key pairs for the updated parent nodes [1].

At each updated level, the committer sends the path secret to members in the sibling subtree. It uses Hybrid Public Key Encryption (HPKE) to encrypt one copy for each usable node key needed to reach those members. One copy suffices if they all share the corresponding private key. The update path in the Commit carries the fresh public keys and the encrypted path secrets. Each recipient decrypts a path secret and derives the key pair for its associated node and the updated key pairs above that node. Members derive the commit secret from the last path secret and use it in the MLS key schedule for the next epoch [1].

## Hybrid key establishment in MLS

Our scheme uses the output of hybrid key establishment to derive the key that encrypts a path secret. Members use the recovered path secret to derive updated tree keys and the commit secret.

One IETF draft proposes MLS cipher suites that combine classical and post-quantum key establishment within a single MLS session [6]. A separate draft, the Amortized PQ MLS Combiner, uses a secret exported from a post-quantum MLS session as a pre-shared key in a classical MLS session [7]. During an arity change, our scheme temporarily keeps the old and new ratchet trees in the same MLS session.

## Multi recipient encryption and tree degree

Alwen et al. explicitly analyze mKyber for TreeKEM and for an m-ary variant [2]. Sharing a large common ciphertext component makes additional recipients comparatively inexpensive. Consequently, a reduction in path depth may compensate for the greater number of siblings at each level. Their treatment already establishes the architectural motivation for higher arity. Our remaining question concerns migration between arities and management of the old keys during that process.

Chevalier et al. study tree evolution and degree selection for MLS [3]. Their reported preference for ternary trees under some post-quantum parameter sets reinforces that the useful degree depends on the cost model. We restrict the candidate degrees to two, four, and eight; this restriction does not establish global optimality. Table 1 positions the present work relative to the closest approaches. A broader comparison should use the same topology assumptions and cost model across several candidate degrees.

@table Closest related approaches and the scope of the present contribution
Work | Main mechanism | Relationship to this study
MLS [1] | Standard ratchet-tree state and key schedule | Baseline architecture; this extension is not RFC interoperable
Alwen et al. [2] | mKyber and m-ary TreeKEM | Establishes multi-recipient and higher-arity motivation
Chevalier et al. [3] | Tree evolution and degree optimization | Studies how tree degree affects the cost of TreeKEM updates
MLS drafts [6, 7] | Hybrid suites or two-session amortization | Combine algorithms within a cipher suite [6] or link two MLS sessions [7]
This work | Gradual migration using keys from the old tree | Analyzes migration cost and retained-key exposure

## Scope and Security of Established KEM Schemes

Giacon et al. describe KEM combiners that preserve security against chosen-ciphertext attacks when at least one component KEM is secure against those attacks and the combiner satisfies the assumptions of its proof [8]. Barbosa et al. analyze the combiner used by X-Wing under two sets of assumptions [9]. One analysis relies on the underlying KEM’s security against chosen-ciphertext attacks (IND-CCA) and assumes the hash function behaves as a pseudorandom function. The other relies on the strong Diffie–Hellman assumption, ciphertext second-preimage resistance (C2PRI) of the KEM, and a hash function modeled as a random oracle. These results guide the analysis of other KEMs that satisfy the same assumptions. Similarly, the symbolic TreeKEM proof establishes guarantees for its specified MLS protocol [10]. FIPS 203 standardizes the single-recipient KEM ML-KEM [11]. The multi-recipient scheme used in our cost analysis is mKyber, which Alwen et al. specify and analyze separately [2].

mKyber enjoys standard non-adaptive multi-user IND-CCA security [2]. For ciphertext binding, Alwen et al. show that their Fujisaki–Okamoto (FO) construction is collision resistant if the hash function used to derive the shared key is collision resistant [12]. Here, u is the ciphertext component shared by all recipients, and v_i is the component for recipient i. For a fixed recipient, mKyber includes (u,v_i) in the final KDF input whether the re-encryption check passes or fails (Algorithm 9 in Alwen et al. [2]). With unambiguous encoding, two distinct recipient ciphertexts that yield the same shared key therefore give a KDF collision. Thus, per-recipient C2PRI follows under the assumption that the final KDF is collision resistant.

Alwen et al. also describe amKyber, a variant of mKyber with a stronger security guarantee. In its security model, an attacker can choose which recipients’ private keys to obtain as the attack proceeds. This is known as adaptive corruption [2].

# Hybrid TreeKEM updates

A TreeKEM update gives the group a fresh secret for its next epoch. The committer generates new keys along its path to the root, and the other members receive the path secrets they need to reproduce the appropriate keys. We first illustrate this process in standard binary TreeKEM [1], then describe how our construction encrypts those path secrets using classical and post-quantum KEMs.

## Tree state and update flow

Each member occupies a leaf and holds its leaf’s private key. Members below an internal node can share that node’s private key. Encrypting one copy of a path secret to the node reaches all members who hold that private key. The public tree records the public keys for the nodes that have keys. A member’s direct path consists of the internal nodes from the parent of its leaf to the root [1].

Consider four members in a binary tree, with members 1 and 2 under one parent and members 3 and 4 under the other. When member 1 commits an update, it generates fresh keys for its leaf and samples a path secret for the parent it shares with member 2. It derives the root path secret from that first secret and generates new keys for both internal nodes. The Commit carries the fresh public keys and two encrypted path secrets, assuming members 3 and 4 hold their parent’s private key. Member 1 encrypts the first path secret to member 2’s leaf key. It encrypts the root path secret to the shared key of the node above members 3 and 4 [1].

Member 2 decrypts the first path secret and derives the root path secret from it. Members 3 and 4 decrypt the root path secret directly. Each recipient can derive the updated node keys from the point where it joins the committer’s path up to the root. All four members derive the commit secret from the root path secret and use it in the MLS key schedule to advance to the next epoch [1].

Our construction follows the same sequence in a tree of arity two, four, or eight. Each node with usable key material has both a classical and a post-quantum key pair. At each updated internal node, the intended recipients are the members in its child subtrees outside the committer’s branch. The committer uses both KEMs to establish the key material that protects the encrypted copy sent to each selected node. During migration, Section 4 allows some of those copies to be encrypted using eligible keys retained from the old tree.

## Secret derivation and key encapsulation

The committer generates fresh keys for its leaf and samples a path secret for the first internal node it updates. For a node v on that path, ps_v is its path secret and ns_v is the node secret used to generate its keys. KDFExpand expands an existing secret for a specific purpose. In the equations, a comma separates function arguments, and || concatenates byte strings.

The context ctx_(v,e) records the group identifier, epoch number, tree version, arity, and node identity. The node identity is the node’s position in that tree. The application assigns the group identifier to distinguish this MLS group from others [1]. In Equation (1), the expansion takes the path secret and uses the label “node” to derive the node secret.

@eq ns_{v} = KDFExpand(ps_{v}, "node" || ctx_{v,e})

The committer expands the node secret with separate labels to obtain one seed for each KEM’s key-generation algorithm. To advance up the path, it uses the label “path” to expand the current path secret into the parent’s path secret according to Equation (2). It repeats these derivations up to the root.

@eq ps_{parent(v)} = KDFExpand(ps_{v}, "path" || ctx_{v,e})

Once the new keys and path secrets are ready, the committer selects existing keys with which to encrypt each path secret. In Equations (3)–(5), v denotes a selected recipient node. The classical encapsulation for that node yields a shared secret ss_v^C and a ciphertext ct_v^C. At a path level j, the mKyber encapsulation yields the corresponding shared secret ss_v^PQ, a common ciphertext component u_j for the level, and the component w_(j,v) for node v. Alwen et al. write this recipient component as v_i, where i indexes a recipient in their encapsulation batch [2]. The public keys in a batch must belong to the same mKyber parameter domain.

Equation (3) uses KDF to combine the two shared secrets and the other binding inputs into one hybrid shared secret. The label label_v combines the fixed string “HybridTreeKEM-Node” with the group identifier, epoch number, tree version, arity, and recipient-node index. The fixed string identifies the purpose of this derivation. Encode(pk_v^C) gives both sides the same byte representation of the recipient’s classical public key.

@eq hs_{v} = KDF(ss_{v}^{C} || ss_{v}^{PQ} || ct_{v}^{C} || Encode(pk_{v}^{C}) || label_{v})

Equation (3) includes the mKyber shared secret as its post-quantum input. Section 2.4 explains how the derivation of that secret binds the post-quantum ciphertext under the assumptions of the per-recipient C2PRI argument. Applying the X-Wing proof approach to Equation (3) also requires verifying the combiner’s other assumptions [9]. The protocol must authenticate the ciphertexts together with the information identifying the recipient node, group, and transition state.

The committer expands the hybrid shared secret into the encryption key and nonce in Equation (4). It uses them to encrypt the path secret ps_target that the selected recipients need, as shown in Equation (5). The associated data aad_v binds this ciphertext to the intended group and transition state.

@eq (k_{v}, nonce_{v}) = KDFExpand(hs_{v}, "path-encryption" || ctx_{v,e})

@eq c_{v}^{path} = AEAD.Seal(k_{v}, nonce_{v}, aad_{v}, ps_{target})

The Commit carries the fresh public keys and the ciphertexts needed to recover the path secrets. For each selected recipient node, it carries the classical KEM ciphertext, the recipient-specific mKyber component, and the encrypted path secret. It carries the common mKyber component once per used level. Each recipient uses the private keys for its selected node to decapsulate both KEM components, recomputes the key and nonce, and checks the authenticated ciphertext when recovering its path secret. From that secret, it derives the updated node keys up to the root and the commit secret for the MLS key schedule.

## State and assumptions

The group consists of the authenticated members that share the epoch secret. Each member keeps the MLS group context, its view of the public tree, the private keys it has obtained for its leaf and direct path, and the secrets for the current epoch. The group context records the group identifier, epoch number, cipher suite, and the tree and transcript hashes [1]. During migration, members also retain the old-tree keys still needed for delivery and track the authenticated transition information described in Section 4.

We consider an adversary that can observe, delay, reorder, replay, or modify delivery traffic. Compromising a member can reveal its tree private keys and current epoch secrets. The recovery analysis in Section 5 assumes that the adversary has stopped obtaining new state from the affected member. A member that remains authorized and knows the group secret can read group messages. A delivery service that suppresses Commits can prevent progress.

Equations (1)–(5) describe the proposed construction. A complete specification still needs to fix the byte encodings, choice of KDF, division of its output into key and nonce, encoding of associated data, and nonce management for repeated delivery. Section 5 discusses the security assumptions that such a specification would need to satisfy.

Table 2 lists the symbols used in the protocol description and cost analysis.

@table Notation used in the protocol and cost analysis
Symbol | Meaning
n, e, m, d, d′ | Active member count, epoch number, general tree arity, current arity, and target arity, respectively.
v, parent(v), i, j | Tree node, its parent, recipient index in mKyber, and path level index, respectively.
ctx_{v,e}, label_{v}, aad_{v} | Derivation context, combiner label, and authenticated associated data, respectively.
ps_{v}, ns_{v}, ps_{target} | Path secret and node secret at node v, and path secret selected for encryption, respectively.
pk_{v}^{C}, ss_{v}^{C}, ct_{v}^{C} | Classical recipient public key, classical shared secret, and classical KEM ciphertext, respectively.
ss_{v}^{PQ}, hs_{v} | Post-quantum shared secret and hybrid shared secret, respectively.
(u,v_{i}), (u_{j},w_{j,v}) | Common and recipient ciphertext components in mKyber, and the corresponding pair at level j for node v in this scheme.
k_{v}, nonce_{v}, c_{v}^{path} | Encryption key, nonce, and authenticated ciphertext of the path secret, respectively.
KDF, KDFExpand, Encode | Combiner derivation, labeled expansion from an existing secret, and prescribed byte encoding, respectively.
q_{e}, B_{d}, B_{d′}, B_{tr}, Δ | Forecast update count, costs per update at current and target arities, extra cost of the transition Commit, and minimum required net saving. Costs and savings are in bytes.
S, M(v), C | Intended recipient set, current members covered by node v, and selected cover of recipient nodes, respectively.
C_{leaf}, C_{ideal}, C_{new}, C_{old} | Recipient node counts for individual delivery, the fully populated reference, the new tree, and the old tree, respectively.
H_{new}, H_{old}, θ_{new}, θ_{old} | Normalized delivery savings for the new and old trees, followed by their retirement thresholds.
h, L, q_{j}, R | Published internal node key pairs, used path levels, recipient nodes at level j, and total recipient nodes across levels, respectively.
B_{core}, h_{d}(n), B_{healthy}(d,n) | Modeled key and KEM bytes, rounded tree height, and key and KEM bytes for a fully populated tree, respectively.
B_{first}, B_{old}, B_{new}, Q | First transition cost, old and new reference costs per update, and required number of later updates, respectively. Costs are in bytes.
s, t, p_{s}(t), E[c_{s}(t)] | Subtree size, number of member updates, probability of at least one update in the subtree, and expected delivery cost in node keys, respectively.

# Adaptive tree migration

An increase in arity changes where members sit in the tree. At the start of migration, most internal nodes in the new tree have no shared keys. Our mechanism uses the new tree to generate path secrets and the commit secret, and temporarily retains eligible old-tree keys to deliver some of those path secrets. The group continues through a single sequence of epochs while it retains both trees. Later Commits can establish keys at previously blank nodes in the new tree, reducing the need to use the old keys.

## Starting and executing a transition

The initiating committer assigns current members to leaves in the new tree. It includes the target arity, new tree version, and leaf assignment in the authenticated Commit. It generates fresh keys for its own leaf and for the internal nodes it updates up to the new root. Other internal nodes initially have no key pairs.

For each updated internal node in the new tree, the committer identifies the members in the child subtrees outside its own branch. These members need that node’s path secret. The committer first uses eligible internal keys from the new tree. For recipients still uncovered, it uses eligible internal keys from the old tree, then current leaf keys if needed. Section 4.2 gives the conditions for selecting the keys. A member recovers the path secret addressed to it and derives the remaining secrets up to the new root.

Figure 1 shows a binary-to-four-ary transition with eight existing members and eligible old-tree keys. Member 1 is the committer. It samples a path secret for node A, the parent of its leaf in the new tree, and derives the new root path secret. The Commit announces fresh public keys for leaf 1, A, and the new root, as well as the arity, tree version, and member-to-leaf assignment.

Members 2–4 need A’s path secret. Member 1 encrypts it once to member 2’s current leaf keys and once to the old node covering members 3–4. These three members recover A’s path secret using the matching private keys and derive the new root path secret. Members 5–8 are in the other branch. Their new parent has no shared key, so member 1 encrypts the new root path secret once to old node R. All four members use R’s private keys to recover that secret. The Commit carries the ciphertexts for these three deliveries. All eight members use the new root path secret to derive the commit secret.

@figure migration.png|Transition Commit from member 1. The left panel marks the existing keys used to encrypt path secrets. The right panel marks the nodes with fresh keys after the Commit and shows only branches containing members.

Algorithm 1 gives the steps for the first transition Commit. Steps 1–5 are performed by the committer. Step 6 is performed locally by each recipient, and Step 7 describes how members advance the epoch.

Step 1 checks whether migration can start. The committer verifies the current group state, checks that no transition is active, and applies the group-size and savings conditions described below.

Step 2 prepares the target tree. The committer assigns current members to its leaves and records the target arity, tree version, and leaf assignment for the Commit. It keeps the old tree available for delivery. Internal nodes in the target tree start without keys.

Step 3 prepares the update path. The committer generates fresh leaf keys and samples the first path secret. It then derives the remaining path secrets and node keys up to the new root as described in Section 3.2.

Step 4 selects the delivery keys for each path secret. The committer first tries eligible internal nodes in the new tree. For recipients still uncovered it uses eligible internal nodes in the old tree, then individual leaf keys. Each selection covers only recipients still waiting for the secret. Together the selected nodes must satisfy Equation (7).

Step 5 encrypts and sends the update. The committer uses the hybrid construction in Section 3.2 to encrypt the path secret for each selected node. The authenticated Commit carries the transition information, the fresh public keys, the KEM ciphertexts, and the encrypted path secrets.

Step 6 verifies the received update. The recipient checks the Commit and reconstructs the target tree from its authenticated transition information. It opens its encrypted path secret and derives the keys from that point to the new root. It rejects the update if verification or decryption fails or the derived public keys disagree with those announced in the Commit.

Step 7 advances the epoch. The committer already has the root path secret from Step 3, and each recipient has derived it in Step 6. Members derive the commit secret from it and use that secret in the MLS key schedule. Later Commits can establish keys at previously blank nodes. Section 4.3 gives the rule for discarding the retained tree.

@algorithm Starting and advancing a migration
```text
Input  G (current group state), c (committer), dTarget (target arity)
Output Authenticated transition Commit and accepted next epoch

1  if not VerifyGroupState(G) or TransitionActive(G)
       or not MigrationCondition(G, dTarget): stop
2  T_old ← CurrentTree(G)
   T_new, version, mapping ← PrepareTargetTree(G, dTarget)
3  path, pathSecrets, publicKeys ← UpdatePath(T_new, c)
   rootSecret ← pathSecrets[Root(T_new)]
4  for each updated internal node x in path:
       S ← MembersInOtherChildSubtrees(T_new, x, c)
       C ← EligibleInternalNodes(T_new, S)
       C ← C ∪ EligibleInternalNodes(T_old, S ∖ Covered(C))
       C ← C ∪ CurrentLeaves(S ∖ Covered(C))
       require C satisfies Equation (7)
5      delivery[x] ← EncryptPathSecret(pathSecrets[x], C)
   msg ← AuthenticateCommit(G, dTarget, version, mapping,
                            publicKeys, delivery)
   broadcast msg
6  on receipt of msg by a recipient:
       require VerifyCommitAndTransition(G, msg)
       T_new ← ReconstructTargetTree(G, msg)
       x, s ← OpenPathSecretOrReject(msg, heldPrivateKeys)
       rootSecret, nodeKeys ← DeriveToRoot(T_new, x, s)
       require PublicKeys(nodeKeys) match announced keys
7  for the committer and each recipient with a verified update:
       commitSecret ← DeriveCommitSecret(rootSecret)
       retain CurrentTree(G) for eligible delivery
       AcceptNewTreeAndAdvanceEpoch(T_new, commitSecret)
```

The decision to send the first transition Commit depends on group size and projected savings. In the illustrative policy, a change from arity two to four requires at least 128 members for five epochs. A change from four to eight requires at least 2,048 members for ten epochs.

Let q_e be the forecast number of later Commits with an update path. Let B_d and B_d′ be the modeled bytes per update in the fully populated current and target trees, respectively. Their difference estimates the saving per later update. The first transition Commit costs B_tr extra bytes compared with an ordinary update in the old tree. The transition starts when the projected savings over the forecast exceed that extra cost by more than the chosen threshold Δ.

@eq q_{e}(B_{d} - B_{dprime}) - B_{tr} > Delta

If the group shrinks or sends fewer updates than forecast, the realized savings may fall short. The expected workload informs both the forecast and the threshold.

## Selecting recipients and handling membership changes

For a path secret, let S contain the intended recipients, M(v) contain the current members whose leaves are at or below node v in its tree, and C contain the selected recipient nodes. The committer must select nodes that cover only members of S, cover every member of S, and have no overlapping coverage. Equation (7) states these requirements for nodes v and w in C.

@eq M(v) ⊆ S,   ⋃_{v∈C} M(v) = S,   M(v) ∩ M(w) = ∅  for v ≠ w

Coverage alone is insufficient. A selected node must have authenticated public keys, the intended recipients must hold the matching private keys, and no removed member may have held those private keys. A removal can therefore rule out a key even if all the members still below the node should receive the secret. The committer tries eligible descendants of that node and uses current leaf keys for any members still uncovered.

For example, if member 5 in Figure 1 is removed after holding the keys of old node R, the committer cannot use R for a fresh path secret for members 6–8. It could encrypt separately to member 6’s leaf keys and to the old node shared by members 7 and 8, provided those keys remain eligible.

A joining member is assigned a leaf in the new tree. As in MLS, a Welcome message supplies its initial group state [1]. The migration design still needs to specify how later changes to the member-to-leaf assignment are authenticated and what the Welcome carries to initialize the new member while withholding secrets from the old tree.

## When to discard the old tree

As members update paths in the new tree, more branches can acquire shared keys. We compare how many copies of one path secret the committer would need to encrypt to the same recipient set S under four conditions. C_leaf counts one copy per member. C_ideal is the fewest copies in a fully populated target tree with the same leaf assignment and all internal keys usable. C_new and C_old are the fewest copies using eligible internal keys from the current new tree or from the retained old tree, respectively. Both comparisons allow current leaf keys when needed.

When leaf-only delivery requires more copies than the fully populated target tree, Equation (8) measures each tree’s savings relative to that reference. Each numerator counts copies saved compared with individual delivery. The denominator counts the copies the fully populated target tree would save. A value of zero means the tree saves no copies. A value of one means it saves as many as the fully populated target tree.

@eq H_{new} = \frac{C_{leaf} - C_{new}}{C_{leaf} - C_{ideal}},   H_{old} = \frac{C_{leaf} - C_{old}}{C_{leaf} - C_{ideal}}

For members 5–8 in Figure 1, individual delivery requires four copies. The fully populated new tree would require one copy, encrypted to their shared parent. Since that parent has no keys, the current new tree still needs four copies. The old tree needs one copy via node R. Thus H_new = 0 and H_old = 1 for these recipients, which favors retaining the old tree.

Equation (9) permits discarding the old tree when the new tree saves enough copies or the old tree saves too few. For a change from arity two to four, the illustrative thresholds are θ_new = 0.70 and θ_old = 0.50. For a change from four to eight, the new-tree threshold rises to 0.80.

@eq discard old tree ⇐ (H_{new} ≥ theta_{new}) ∨ (H_{old} < theta_{old})

The example evaluates one delivery. A group-wide policy must specify how to combine results across different recipient sets. It must also decide how to handle a zero denominator, which occurs when individual delivery and the fully populated reference require the same number of copies, and values above one, which can occur when the old tree needs fewer copies than the reference.

After members accept an authenticated retirement change, they discard the old tree and erase its retained private keys. Section 5 examines how retaining those keys affects forward secrecy and recovery after compromise.

# Security analysis

## Confidentiality and authentication

The hybrid construction aims to keep path secrets confidential when at least one KEM remains secure and the combiner’s security assumptions hold [8]. The X-Wing proof approach discussed after Equation (3) requires ciphertext second-preimage resistance (C2PRI) [9]. For a fixed recipient, C2PRI means that finding a different ciphertext that decapsulates to the same shared key as a given honestly generated ciphertext is computationally infeasible, even with the recipient’s private key. Section 2.4 uses the mKyber decapsulation procedure in [2] to argue for this property under the assumption that the final KDF is collision resistant. Applying this approach to Equation (3) still requires checking the combiner’s other assumptions, including independent randomness for the two encapsulations. A formal security proof for the proposed migration mechanism remains open.

The transition adds an authentication obligation beyond encapsulation. Members must agree on which tree supplies the commit secret, its arity and version, the fixed leaf mapping, and the old keys eligible for encryption. Otherwise, even an honestly encrypted path secret could be interpreted in different trees. A receiver should accept state changes only after validating the commit and its bound transition context. A precise proof would have to connect these checks to a group-state agreement invariant across adds, removals, updates, and retirement. The existing symbolic proof for standard TreeKEM cannot simply be reused [10].

The hybrid KEM supplies the key material for encrypting the path secret. MLS uses a digital signature to authenticate the sender of a Commit [1]. The analysis of hybrid key establishment assumes that Commit authentication remains secure.

## Forward secrecy and retained state

Forward secrecy during migration remains unproven. In MLS, deleting old ratchet-tree private keys helps protect earlier epochs after a later compromise [1]. During migration, some of these keys remain usable. If an attacker records a migration Commit and later obtains the retained keys needed to decapsulate both KEM components, the attacker can recover the path secret encrypted for that node. Deriving that epoch’s message keys also requires the MLS key-schedule inputs listed in Section 5.3.

## Post compromise recovery can be group wide

Consider an attacker who knows a retained old-tree node’s classical and post-quantum private keys. If a later Commit encrypts a fresh path secret to that node, the attacker can recover the path secret and derive the new root path secret and the commit secret from it. In MLS, deriving the new epoch’s secrets also uses the init secret from the preceding epoch, the new group context, and any pre-shared key material used for the new epoch [1]. If the attacker also has these inputs, it can derive the keys that protect messages for the whole group in that epoch.

Consequently, recovery requires that the attacker lose access to every delivery route capable of revealing the fresh contribution, under the relevant compromise scenario. An honest update is insufficient if the same contribution remains accessible through a key from the old tree already known to the attacker. Continued compromise or an authorized malicious recipient prevents the desired recovery regardless of arity. This is a conditional argument about secret dependencies.

# Communication and resource analysis

## Accounting by component

Let h be the number of published nonleaf path-node key pairs, L the number of nonempty encapsulation levels, q_j the number of delivery endpoints at level j, and R their total. For the analytical parameter setting, take 32-byte classical public keys and encapsulations. The mKyber parameters are a 768-byte public key, a 704-byte common ciphertext, and a 48-byte per-recipient component [2]. The resulting key-and-KEM payload is

@eq R = ∑_{j=1}^{L} q_{j},   B_{core} = 800h + 704L + 80R

The 800h term publishes both public keys; 704L charges one common component at each used level; and 80R charges a classical encapsulation and a post-quantum recipient component. These coefficients specify the lengths of the selected cryptographic components. Fragmented recipient resolutions increase R without necessarily changing h.

Equation (10) excludes the encrypted path-secret payload, its authentication tag, signatures, proposals, leaf objects, vector lengths, and other framing. If each recipient receives one 32-byte path secret with a 16-byte authentication tag, the accounted cryptographic payload becomes B_core + 48R before the remaining framing. This conditional extension illustrates how payload assumptions affect the accounting; the remaining protocol fields would require further terms.

For a fully populated balanced reference, approximate h by the rounded height h_d(n), take L = h, and take R = (d − 1)h:

@eq h_{d}(n) = ⌈log_{d}(n)⌉,   B_{healthy}(d,n) = [1504 + 80(d - 1)]h_{d}(n)

The resulting per-level coefficients are 1,584, 1,744, and 2,064 bytes for degrees two, four, and eight. A partially filled tree need not have d − 1 occupied siblings at every level. Equation (11) is therefore an idealized reference approximation, not the exact cost for every population or tree shape. In particular, its ceiling-induced jumps arise from rounding the reference height.

@table Public key and encapsulation bytes for the fully populated reference in Equation 11
Members | Binary | Four ary | Eight ary
128 | 11,088 | 6,976 | 6,192
129 | 12,672 | 6,976 | 6,192
512 | 14,256 | 8,720 | 6,192
1,024 | 15,840 | 8,720 | 8,256
1,025 | 17,424 | 10,464 | 8,256
2,048 | 17,424 | 10,464 | 8,256
4,096 | 19,008 | 10,464 | 8,256

Table 3 evaluates Equation (11) directly for the listed group sizes. At n = 129 the binary-to-four-ary reduction is 5,696/12,672 = 44.95%. At n = 1,025 the four-to-eight-ary reduction is 2,208/10,464 = 21.10%. These are reductions in the modeled components only. The latter mathematical opportunity also occurs below the proposed 2,048-member transition threshold, illustrating the difference between a cost curve and an operational policy.

## Initial cost and amortization

If no usable internal node key exists, a transition may deliver to n − 1 leaves. A simplified first-commit model for target arity d′ is

@eq B_{first} ≈ 1504h_{dprime}(n) + 80(n - 1)

Assume for this calculation that every subsequent commit immediately achieves the cost of the fully populated target tree. Let B_old and B_new be the reference costs of remaining in the old tree and operating in the new tree. When B_old > B_new, the additional number of commits at that cost needed after the first transition commit is

@eq Q = ⌈max(0, \frac{B_{first} - B_{old}}{B_{old} - B_{new}})⌉

Equation (13) compares the transition with an old-tree commit in the same first position. It consequently charges only the excess B_first − B_old. Table 4 evaluates Equations (11)–(13) for illustrative group sizes, using the displayed model inputs. When the denominator is nonpositive, this steady-cost model gives no positive amortization benefit.

@table Illustrative break even with subsequent updates at the fully populated tree cost
Transition | Members | B_old | B_first | B_new | Q
2 to 4 | 129 | 12,672 | 16,256 | 6,976 | 1
2 to 4 | 1,024 | 15,840 | 89,360 | 8,720 | 11
4 to 8 | 1,025 | 10,464 | 87,936 | 8,256 | 36
4 to 8 | 2,048 | 10,464 | 169,776 | 8,256 | 73
4 to 8 | 4,096 | 10,464 | 333,616 | 8,256 | 147

The assumptions pull in different directions. Leaf-only delivery can overstate the first cost when keys from the old tree can be used, whereas immediate maturity understates later costs when the new tree remains sparse. The table is therefore a scenario calculation, not a guaranteed upper or lower bound for complete migration. A complete analytical comparison must instead sum the costs for the same sequence of group changes, including the transition, subsequent delivery, retirement, and any additional setup or Welcome traffic.

## Occupancy and asymptotic limits

We also consider a simplified occupancy argument. For a fixed subtree of s members in a static group of n, after t independent uniformly chosen member updates, the probability of at least one update in that subtree and its associated one-node-versus-leaves cost are

@eq p_{s}(t) = 1 - (1 - s/n)^{t},   E[c_{s}(t)] = 1 + (s - 1)(1 - s/n)^{t}

This model assumes that an update in the subtree makes its relevant aggregate key usable and that no later removal invalidates it. Summing the second expression requires an explicit set of disjoint relevant subtrees. It does not justify using the same distribution after conditioning on “effective” updates, nor does it predict costs for arbitrary churn. The formula therefore supplies intuition for gradual population only under the stated sampling and key-validity assumptions.

For fixed arity, storing the public tree takes O(n) space and a member's path private state takes O(log n) space. Retaining old and new structures preserves these asymptotic orders while increasing constants. Complete-tree information in a Welcome can remain linear in n. Similarly, a commit's upload size and a delivery service's total broadcast volume are different: transmitting a full B-byte object to n receivers can cost approximately nB bytes.

# Discussion and limitations

The design shifts part of an arity change from an immediate rebuild into subsequent ordinary commits. Retaining the old tree provides a way to make that shift: old internal keys can reduce leaf-level delivery while the new tree acquires usable internal state. The same retained keys prolong dependencies on historical secrets. Communication efficiency and compromise recovery must therefore be treated as separate objectives, even when both motivate refreshing tree state.

The analytical savings show where the chosen parameter dimensions can make a higher arity attractive. They do not determine the best arity or threshold. A broader analytical treatment should include ternary and other degrees, exact occupied topology, heterogeneous update frequencies, repeated removals, and cumulative costs over both growing and shrinking groups. Fixed-degree policies, immediate rebuilding, and policies that temporarily retain the old tree should be compared for the same mathematical sequence of group changes, with setup, Welcome, and retirement costs included.

The most urgent protocol work is to finalize the hybrid combiner, its encodings, and the state-transition rules. A security model must track historical node-key knowledge during migration, distinguish passive post-quantum confidentiality from active authentication, and define the conditions for recovery. A formal treatment should include authenticated tree-version agreement, removal eligibility, and atomic retirement at each receiver. The present conditional analysis identifies these obligations without claiming that they have been discharged.

The analytical scope also has limits. The fully populated reference replaces exact occupied topology by a rounded-height approximation, while the break-even examples assume that the new tree immediately operates at the fully populated reference cost. A tighter analysis would bound the cumulative delivery cost while the new tree remains sparse and would specify how changes in membership affect those bounds. Such a result is not supplied by the present examples.

# Conclusion

Adaptive arity in hybrid TreeKEM is useful only if the costs and security consequences of changing the tree are included. The proposed mechanism uses the new root to determine the group's fresh secret contribution and temporarily retains keys from the old tree to encrypt new path secrets while internal keys are established. Its reference model exhibits lower mature-tree key-and-KEM payload at selected larger arities, while the transition examples show that repaying initial cost can require many later commits. These analytical examples do not prove the construction secure or establish that one migration policy has lower cumulative cost for every sequence of group changes. Its communication savings must therefore be evaluated together with key freshness, authentication, and the conditions for recovery.

# Research provenance and availability

This article derives from Mohammadreza Parsania's Persian master's thesis, Hybrid Group Key Exchange based on TreeKEM, University of Isfahan, 2026 [4]. All numerical examples in this article are calculated from the equations and parameter lengths stated in the text.

# References

@ref 1|Richard Barnes, Benjamin Beurdouche, Raphael Robert, Jon Millican, Emad Omara, and Katriel Cohn-Gordon. The Messaging Layer Security (MLS) Protocol. RFC 9420, July 2023.|https://doi.org/10.17487/RFC9420
@ref 2|Joël Alwen, Matthew Campagna, Dominik Hartmann, Shuichi Katsumata, Eike Kiltz, Jake Massimo, Marta Mularczyk, Guillermo Pascual-Perez, Thomas Prest, and Peter Schwabe. How Multi-Recipient KEMs can help the Deployment of Post-Quantum Cryptography. Paper presented at the Fifth NIST PQC Standardization Conference, 2024, 15 pages.|https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf
@ref 3|Céline Chevalier, Guirec Lebrun, Ange Martinelli, and Jérôme Plût. The Art of Bonsai: How Well-Shaped Trees Improve the Communication Cost of MLS. Cryptology ePrint Archive, Paper 2024/746, 2024; revised 11 April 2025.|https://eprint.iacr.org/2024/746
@ref 4|Mohammadreza Parsania. Hybrid Group Key Exchange based on TreeKEM. Master's thesis, University of Isfahan, 2026. In Persian, with an English title and abstract.|
@ref 5|Richard Barnes, Karthikeyan Bhargavan, Benjamin Lipp, and Christopher A. Wood. Hybrid Public Key Encryption. RFC 9180, February 2022.|https://doi.org/10.17487/RFC9180
@ref 6|Rohan Mahy and Richard L. Barnes. ML-KEM and Hybrid Cipher Suites for Messaging Layer Security. Internet-Draft draft-ietf-mls-pq-ciphersuites-06, 21 July 2026. Work in progress.|https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/06/
@ref 7|Xisen Tian, Britta Hale, Marta Mularczyk, and Joël Alwen. Amortized PQ MLS Combiner. Internet-Draft draft-ietf-mls-combiner-02, 20 October 2025. Expired 23 April 2026; work in progress.|https://datatracker.ietf.org/doc/html/draft-ietf-mls-combiner-02
@ref 8|Federico Giacon, Felix Heuer, and Bertram Poettering. KEM Combiners. In Public-Key Cryptography – PKC 2018, Part I, Lecture Notes in Computer Science 10769, pp. 190–218. Springer, 2018.|https://doi.org/10.1007/978-3-319-76578-5_7
@ref 9|Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, and Bas Westerbaan. X-Wing: The Hybrid KEM You've Been Looking For. IACR Communications in Cryptology 1(1), 2024, 22 pages.|https://doi.org/10.62056/a3qj89n4e
@ref 10|Théophile Wallez, Jonathan Protzenko, and Karthikeyan Bhargavan. TreeKEM: A Modular Machine-Checked Symbolic Security Analysis of Group Key Agreement in Messaging Layer Security. Cryptology ePrint Archive, Paper 2025/410, 2025. Author version of the IEEE Symposium on Security and Privacy paper.|https://eprint.iacr.org/2025/410
@ref 11|National Institute of Standards and Technology. Module-Lattice-Based Key-Encapsulation Mechanism Standard. FIPS 203, 13 August 2024.|https://doi.org/10.6028/NIST.FIPS.203

@ref 12|Joël Alwen, Dominik Hartmann, Eike Kiltz, Marta Mularczyk, and Peter Schwabe. Post-Quantum Multi-Recipient Public Key Encryption. In Proceedings of the 2023 ACM SIGSAC Conference on Computer and Communications Security, pp. 1108–1122. ACM, 2023.|https://doi.org/10.1145/3576915.3623185
