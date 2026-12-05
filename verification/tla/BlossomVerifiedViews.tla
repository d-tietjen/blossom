---- MODULE BlossomVerifiedViews ----
EXTENDS Naturals, FiniteSets

\* A bounded, single-epoch state machine. Validator 0 may equivocate.
\* Messages and certificates carry authenticated identities, views and values.
\* A portable epoch-hash share is released only after a same-view commit QC.
\* The abstract values both pass application validation.
CONSTANTS MaxView, AllowByzantineSupport

Validators == 0..3
Byzantine == 0
Honest == Validators \ {Byzantine}
Quorum == 3
Views == 1..MaxView
Values == {"A", "B"}
Empty == "none"
NoPrepared == <<0, Empty>>
Leader(view) == (view - 1) % Cardinality(Validators)
ByzantineSupport == IF AllowByzantineSupport THEN {Byzantine} ELSE {}

VARIABLES floor, prepares, commits, prepared, changes, proposals, splitAtChange

Init ==
    /\ floor = [n \in Honest |-> 1]
    /\ prepares = [n \in Honest |-> [v \in Views |-> Empty]]
    /\ commits = [n \in Honest |-> [v \in Views |-> Empty]]
    /\ prepared = [n \in Honest |-> NoPrepared]
    /\ changes = {}
    /\ proposals = [v \in Views |-> Empty]
    /\ splitAtChange = FALSE

Voters(votes, view, value) == {n \in Honest: votes[n][view] = value}

\* A Byzantine signature can be available for either value. This overapproximates
\* Byzantine support without requiring its presence in every execution.
HasQC(votes, view, value) ==
    Cardinality(Voters(votes, view, value) \cup ByzantineSupport) >= Quorum

SplitPrepare(view) ==
    /\ \A x \in Values: Voters(prepares, view, x) # {}
    /\ \A x \in Values: ~HasQC(prepares, view, x)

PriorPrepared(view) ==
    {proof \in ((1..(view - 1)) \X Values) : HasQC(prepares, proof[1], proof[2])}
        \cup {NoPrepared}

StatusQuorums(view) ==
    LET SignedStatuses ==
        {status \in changes : status[2] = view}
        \cup {<<n, view, proof>> : n \in ByzantineSupport, proof \in PriorPrepared(view)}
    IN {q \in SUBSET SignedStatuses:
            /\ Cardinality(q) = Quorum
            /\ Cardinality({status[1] : status \in q}) = Quorum}

PermittedValues(q) ==
    LET Proofs == {status[3] : status \in q} \ {NoPrepared}
    IN IF Proofs = {}
        THEN Values
        ELSE {p[2] : p \in {proof \in Proofs : \A other \in Proofs: proof[1] >= other[1]}}

ValidProposal(view, value) ==
    view = 1 \/ \E q \in StatusQuorums(view): value \in PermittedValues(q)

\* Emitting a status durably promises never to send older-view prepares or
\* commits. The signed report is an immutable snapshot of local knowledge.
Report(node, view) ==
    /\ view > floor[node]
    /\ floor' = [floor EXCEPT ![node] = view]
    /\ changes' = changes \cup {<<node, view, prepared[node]>>}
    /\ splitAtChange' = (splitAtChange \/ (view = 2 /\ SplitPrepare(1)))
    /\ UNCHANGED <<prepares, commits, prepared, proposals>>

Propose(view, value) ==
    LET leader == Leader(view) IN
    /\ leader \in Honest
    /\ floor[leader] <= view
    /\ proposals[view] = Empty
    /\ ValidProposal(view, value)
    /\ floor' = [floor EXCEPT ![leader] = view]
    /\ proposals' = [proposals EXCEPT ![view] = value]
    /\ UNCHANGED <<prepares, commits, prepared, changes, splitAtChange>>

Prepare(node, view, value) ==
    /\ floor[node] <= view
    /\ prepares[node][view] = Empty
    /\ IF Leader(view) = Byzantine
        THEN ValidProposal(view, value)
        ELSE proposals[view] = value
    /\ floor' = [floor EXCEPT ![node] = view]
    /\ prepares' = [prepares EXCEPT ![node][view] = value]
    /\ UNCHANGED <<commits, prepared, changes, proposals, splitAtChange>>

\* Collecting a prepare QC is distinct from casting a prepare. An honest node
\* commits only after observing a same-view certificate for its own prepare.
LearnPrepared(node, view, value) ==
    /\ floor[node] = view
    /\ prepared[node][1] < view
    /\ prepares[node][view] = value
    /\ HasQC(prepares, view, value)
    /\ prepared' = [prepared EXCEPT ![node] = <<view, value>>]
    /\ UNCHANGED <<floor, prepares, commits, changes, proposals, splitAtChange>>

Commit(node, view, value) ==
    /\ floor[node] = view
    /\ commits[node][view] = Empty
    /\ prepared[node] = <<view, value>>
    /\ commits' = [commits EXCEPT ![node][view] = value]
    /\ UNCHANGED <<floor, prepares, prepared, changes, proposals, splitAtChange>>

Next ==
    \/ \E node \in Honest, view \in Views: Report(node, view)
    \/ \E view \in Views, value \in Values: Propose(view, value)
    \/ \E node \in Honest, view \in Views, value \in Values:
        \/ Prepare(node, view, value)
        \/ LearnPrepared(node, view, value)
        \/ Commit(node, view, value)

CommittedValues == {x \in Values : \E v \in Views : HasQC(commits, v, x)}
NoSplitCommit == Cardinality(CommittedValues) <= 1

\* Reachability with cooperating honest validators. For the witness disable
\* Byzantine support and ask TLC for a violation of NoRecoveryWitness.
RecoveryWitness == splitAtChange /\ \E v \in (Views \ {1}), x \in Values:
    Voters(commits, v, x) = Honest
NoRecoveryWitness == ~RecoveryWitness

====
