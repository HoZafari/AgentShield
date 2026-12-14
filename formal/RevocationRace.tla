----------------------------- MODULE RevocationRace -----------------------------
EXTENDS Naturals
VARIABLES revoked, reserved, effected, unsafe
vars == <<revoked, reserved, effected, unsafe>>
Init == /\ revoked = FALSE /\ reserved = FALSE /\ effected = FALSE /\ unsafe = FALSE
Revoke == /\ ~revoked /\ revoked' = TRUE /\ UNCHANGED <<reserved, effected, unsafe>>
Reserve == /\ ~revoked /\ ~reserved /\ reserved' = TRUE
           /\ UNCHANGED <<revoked, effected, unsafe>>
Effect == /\ reserved /\ ~effected /\ effected' = TRUE /\ unsafe' = revoked
          /\ UNCHANGED <<revoked, reserved>>
Next == Revoke \/ Reserve \/ Effect
Spec == Init /\ [][Next]_vars
NoPostRevocationEffect == ~unsafe
=============================================================================
