import Lean
import CdsLink
/-!
Static checks on every declaration of the library, for faults that the kernel does not catch: a
theorem can be proved and still say less than it seems to.  Run it from `formal/`:

    ~/.elan/bin/lake env lean scripts/checkers.lean

Three checks are errors, and fail `make proofs`:

* **Axioms.**  Every constant of the library, not only the main theorems that `axioms.lean` lists,
  rests on `propext`, `Classical.choice` and `Quot.sound` alone, and the library declares no axiom
  and no opaque constant.
* **Vacuous hypotheses.**  No theorem's hypotheses can be refuted by `contradiction`, `omega` or
  `simp_all`.  A theorem whose hypotheses contradict one another holds of nothing.
* **Unused binders.**  Every variable a theorem quantifies over appears in the rest of its
  statement.

One check only reports:

* **Arithmetic.**  The natural-number subtractions `a - b` in theorem statements for which
  `b ≤ a` does not follow from the hypotheses, and the divisions and remainders whose divisor is
  not shown to be nonzero.  Lean gives `a - b = 0` when `b > a`, `a / 0 = 0` and `a % 0 = a`.
  Each site listed is one to read, not a fault: the guard may hold for a reason the tactics do not
  find, or the truncated value may be the one meant.

The checks follow the static checkers of Ammanamanchi, Bhat and Biderman, "Faults in Our Formal
Benchmarking" (ICML 2026), without their dependence on Mathlib.
-/

open Lean Meta Elab

namespace Checkers

/-- Whether `name` is declared in a module of this library. -/
def inLibrary (env : Environment) (name : Name) : Bool :=
  match env.getModuleIdxFor? name with
  | some idx => (env.header.moduleNames[idx.toNat]!).getRoot == `CdsLink
  | none => false

/-- Runs `x` with its own heartbeat budget; a timeout counts as `false`. -/
def limited (x : MetaM Bool) : MetaM Bool :=
  tryCatchRuntimeEx
    (withTheReader Core.Context (fun c => { c with maxHeartbeats := 200000 * 1000 }) (withCurrHeartbeats x))
    (fun _ => pure false)

/-- Whether `tac` proves `goal` in the current local context.  Leaves no trace in the state. -/
def proves (goal : Expr) (tac : Syntax) : MetaM Bool := limited do
  let saved ← saveState
  try
    let mvar ← mkFreshExprMVar goal
    let remaining ← (Tactic.run mvar.mvarId! (Tactic.evalTactic tac)).run'
    let proof ← instantiateMVars mvar
    let ok := remaining.isEmpty && !proof.hasSorry && !proof.hasExprMVar
    saved.restore
    return ok
  catch _ =>
    saved.restore
    return false

/-- The tactic that refutes the hypotheses of the theorem `info`, if one does. -/
def vacuous (info : ConstantInfo) : MetaM (Option String) :=
  forallTelescope info.type fun xs _ => do
    let hyps ← xs.filterM fun x => do isProp (← inferType x)
    if hyps.isEmpty then return none
    let tactics : List (String × Syntax) := [
      ("contradiction", ← `(tactic| contradiction)),
      ("omega", ← `(tactic| omega)),
      ("simp_all", ← `(tactic| simp_all)),
      ("simp_all, then omega", ← `(tactic| (simp_all <;> omega)))]
    for (name, tac) in tactics do
      if ← proves (mkConst ``False) tac then return some name
    return none

/-- The variables of the theorem `info` (not hypotheses, not instances) that the rest of its
statement never mentions. -/
def unusedBinders (info : ConstantInfo) : MetaM (Array Name) :=
  forallTelescope info.type fun xs body => do
    let mut unused := #[]
    for i in [0:xs.size] do
      let x := xs[i]!
      if ← isProp (← inferType x) then continue
      let decl ← x.fvarId!.getDecl
      if decl.binderInfo.isInstImplicit then continue
      let mut used := body.containsFVar x.fvarId!
      for j in [i+1:xs.size] do
        if (← instantiateMVars (← inferType xs[j]!)).containsFVar x.fvarId! then used := true
      unless used do unused := unused.push decl.userName
    return unused

/-- The subtractions, divisions and remainders on `Nat` in `e` whose guard the hypotheses in
scope do not give, with the number of such operations examined. -/
def unguardedArithmetic (e : Expr) : MetaM (Nat × Array String) := do
  let examined ← IO.mkRef 0
  let unguarded ← IO.mkRef (#[] : Array String)
  let nat := mkConst ``Nat
  let guardTactic ← `(tactic| first | omega | assumption | decide | simp_all)
  Meta.forEachExpr e fun sub => do
    let args := sub.getAppArgs
    let check (kind : String) (guard : Expr) : MetaM Unit := do
      examined.modify (· + 1)
      unless ← proves guard guardTactic do
        unguarded.modify (·.push s!"{kind}: {← ppExpr sub}")
    if sub.isAppOfArity ``HSub.hSub 6 && args[0]! == nat then
      check "subtraction" (← mkAppM ``LE.le #[args[5]!, args[4]!])
    else if sub.isAppOfArity ``HDiv.hDiv 6 && args[0]! == nat then
      check "division" (mkNot (← mkEq args[5]! (mkNatLit 0)))
    else if sub.isAppOfArity ``HMod.hMod 6 && args[0]! == nat then
      check "remainder" (mkNot (← mkEq args[5]! (mkNatLit 0)))
  return (← examined.get, ← unguarded.get)

/-- Runs every check on every declaration of the library. -/
elab "#checkers" : command => Command.liftTermElabM do
  let env ← getEnv
  let standard := [``propext, ``Classical.choice, ``Quot.sound]
  let constants := env.constants.fold (init := #[]) fun acc name info =>
    if inLibrary env name then acc.push (name, info) else acc
  let constants := constants.qsort fun a b => a.1.toString < b.1.toString
  let mut failures := 0
  let mut theorems := 0
  let mut withHypotheses := 0
  let mut examined := 0
  let mut sites := 0
  for (name, info) in constants do
    let others := (← collectAxioms name).toList.filter (!standard.contains ·)
    unless others.isEmpty do
      failures := failures + 1
      IO.println s!"error: {name} depends on {others}: not one of Lean's three standard axioms"
    match info with
    | .axiomInfo _ => failures := failures + 1; IO.println s!"error: {name} is declared as an axiom"
    | .opaqueInfo _ => failures := failures + 1; IO.println s!"error: {name} is declared opaque"
    | _ => pure ()
    let .thmInfo _ := info | continue
    if name.isInternalDetail then continue
    theorems := theorems + 1
    if ← forallTelescope info.type fun xs _ => xs.anyM fun x => do isProp (← inferType x) then
      withHypotheses := withHypotheses + 1
    if let some tac ← vacuous info then
      failures := failures + 1
      IO.println s!"error: {name} is vacuous: its hypotheses are refuted by {tac}"
    let unused ← unusedBinders info
    unless unused.isEmpty do
      failures := failures + 1
      IO.println s!"error: {name} binds {unused.toList} and never uses them in its statement"
    let (count, unguarded) ← unguardedArithmetic info.type
    examined := examined + count
    sites := sites + unguarded.size
    for site in unguarded do
      IO.println s!"to read: {name}: {site}"
  IO.println s!"{constants.size} constants, {theorems} theorems ({withHypotheses} with hypotheses); \
    {sites} of {examined} subtractions, divisions and remainders in theorem statements have no \
    guard the tactics find; {failures} errors"
  unless failures == 0 do
    throwError "{failures} errors from the static checks"

end Checkers

set_option maxHeartbeats 0 in
#checkers
