----------------------------- MODULE Authority -----------------------------
EXTENDS Naturals
VARIABLES rootRevoked, consumed, effects
vars == <<rootRevoked, consumed, effects>>
Init == /\ rootRevoked = FALSE /\ consumed = FALSE /\ effects = 0
Revoke == /\ ~rootRevoked /\ rootRevoked' = TRUE /\ UNCHANGED <<consumed, effects>>
Dispatch == /\ ~rootRevoked /\ ~consumed /\ consumed' = TRUE
            /\ effects' = effects + 1 /\ UNCHANGED rootRevoked
Next == Revoke \/ Dispatch
Spec == Init /\ [][Next]_vars
TypeOK == /\ rootRevoked \in BOOLEAN /\ consumed \in BOOLEAN /\ effects \in 0..1
AtMostOnce == effects <= 1
EffectNeedsConsumption == effects = 1 => consumed
=============================================================================
