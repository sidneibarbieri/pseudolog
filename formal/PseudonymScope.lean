/-
What a replacement of identities preserves in a log.

A source is the list of identity values selected by a query, in file order. The queries of the
paper read that list in five ways: distinct values, number of distinct values, most frequent
value, values that occur once, and position (first or last).
-/

namespace PseudonymScope

set_option linter.unusedSectionVars false

variable {α β : Type} [DecidableEq α] [DecidableEq β]

/-- No two identities share a replacement. -/
def Injective (f : α → β) : Prop := ∀ a b, f a = f b → a = b

/-- `v` occurs in the list and nothing occurs more often. -/
def IsTop (v : α) (l : List α) : Prop := v ∈ l ∧ ∀ w ∈ l, l.count w ≤ l.count v

/-- Number of distinct values. -/
def distinct : List α → Nat
  | [] => 0
  | a :: l => if a ∈ l then distinct l else distinct l + 1

/-! ### One source: an injective replacement keeps every answer -/

theorem mem_replace {f : α → β} (hf : Injective f) (v : α) (l : List α) :
    f v ∈ l.map f ↔ v ∈ l := by
  constructor
  · intro h
    obtain ⟨w, hw, e⟩ := List.mem_map.mp h
    exact hf w v e ▸ hw
  · exact List.mem_map_of_mem

theorem count_replace {f : α → β} (hf : Injective f) (v : α) (l : List α) :
    (l.map f).count (f v) = l.count v := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp only [List.map_cons, List.count_cons, ih, beq_iff_eq]
    by_cases h : a = v
    · simp [h]
    · have : f a ≠ f v := fun e => h (hf a v e)
      simp [h, this]

theorem top_replace {f : α → β} (hf : Injective f) (v : α) (l : List α) :
    IsTop (f v) (l.map f) ↔ IsTop v l := by
  unfold IsTop
  rw [mem_replace hf, count_replace hf]
  constructor
  · rintro ⟨hv, h⟩
    refine ⟨hv, fun w hw => ?_⟩
    have := h (f w) (List.mem_map_of_mem hw)
    rwa [count_replace hf] at this
  · rintro ⟨hv, h⟩
    refine ⟨hv, fun w hw => ?_⟩
    obtain ⟨u, hu, rfl⟩ := List.mem_map.mp hw
    rw [count_replace hf]
    exact h u hu

theorem distinct_replace {f : α → β} (hf : Injective f) (l : List α) :
    distinct (l.map f) = distinct l := by
  induction l with
  | nil => rfl
  | cons a l ih => simp only [List.map_cons, distinct, mem_replace hf, ih]

theorem first_replace (f : α → β) (l : List α) : (l.map f).head? = l.head?.map f := by
  cases l <;> rfl

theorem last_replace (f : α → β) (l : List α) : (l.map f).getLast? = l.getLast?.map f := by
  simp

/-- Selecting records by fields the replacement leaves alone commutes with the replacement. -/
theorem select_replace {ρ : Type} (keep : ρ → Bool) (value : ρ → α) (rewrite : ρ → ρ)
    (value' : ρ → β) (f : α → β) (hkeep : ∀ r, keep (rewrite r) = keep r)
    (hvalue : ∀ r, value' (rewrite r) = f (value r)) (rs : List ρ) :
    ((rs.map rewrite).filter keep).map value' = ((rs.filter keep).map value).map f := by
  induction rs with
  | nil => rfl
  | cons r rs ih =>
    by_cases h : keep r <;> simp_all

/-! ### Merging two identities always breaks some answer -/

/-- Counting distinct values survives on every source exactly when the replacement is injective. -/
theorem distinct_preserved_iff (f : α → β) :
    (∀ l : List α, distinct (l.map f) = distinct l) ↔ Injective f := by
  constructor
  · intro h a b e
    by_cases hab : a = b
    · exact hab
    · have := h [a, b]
      simp [distinct, e, hab] at this
  · exact fun hf l => distinct_replace hf l

/-- A merge can also promote a group of rare values over the true most frequent one. -/
theorem merge_changes_top :
    ∃ (f : Nat → Nat) (l : List Nat), IsTop 0 l ∧ ¬ IsTop (f 0) (l.map f) := by
  refine ⟨fun n => if n = 0 then 0 else 1, [0, 0, 1, 2, 3], ?_, ?_⟩ <;>
    simp [IsTop, List.count_cons]

/-! ### One replacement per record -/

/-- If no replacement repeats, every value looks equally frequent and all of them tie. -/
theorem per_record_all_tie {l : List β} (h : l.Nodup) (v : β) (hv : v ∈ l) : IsTop v l := by
  refine ⟨hv, fun w _ => ?_⟩
  have h1 : l.count w ≤ 1 := List.nodup_iff_count.mp h w
  have h2 : 0 < l.count v := List.count_pos_iff.mpr hv
  omega

/-! ### Two sources -/

/-- One replacement for all sources keeps exactly the links that were there. -/
theorem shared_scope_keeps_links {f : α → β} (hf : Injective f) (v : α) (a b : List α) :
    (f v ∈ a.map f ∧ f v ∈ b.map f) ↔ (v ∈ a ∧ v ∈ b) := by
  rw [mem_replace hf, mem_replace hf]

/-- Replacements with disjoint images leave no link between two sources. -/
theorem source_scope_cuts_links {f g : α → β} (hfg : ∀ x y, f x ≠ g y) (a b : List α) (t : β) :
    ¬ (t ∈ a.map f ∧ t ∈ b.map g) := by
  rintro ⟨ha, hb⟩
  obtain ⟨x, _, hx⟩ := List.mem_map.mp ha
  obtain ⟨y, _, hy⟩ := List.mem_map.mp hb
  exact hfg x y (hx.trans hy.symm)

end PseudonymScope

#print axioms PseudonymScope.top_replace
#print axioms PseudonymScope.distinct_preserved_iff
#print axioms PseudonymScope.merge_changes_top
#print axioms PseudonymScope.per_record_all_tie
#print axioms PseudonymScope.source_scope_cuts_links
#print axioms PseudonymScope.select_replace
