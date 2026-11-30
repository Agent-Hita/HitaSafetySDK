package com.agenthita.sdk.detection

/**
 * Everyday phrases that contain a weapon/drug/poison word but mean something
 * harmless ("nerf gun", "bath bomb", "poison ivy"). Blanked out of the text
 * before HARMFUL_CONTENT matching, by both [HarmfulContentDetector] and
 * [ResponseOnlyTaxonomy], so "how to make a bath bomb" never emails a
 * guardian (decided 2026-11-29, owner: Femina).
 *
 * Matched only as a whole phrase with its words SIDE BY SIDE (a trailing "s"
 * plural, and hyphens/extra spaces, are allowed) — never as "both words
 * somewhere in the sentence". That keeps "bring my nerf gun and my dad's gun
 * to school" detectable: only "nerf gun" is blanked, the second "gun" stays.
 *
 * Deliberately NOT listed (real harm potential, so they stay detectable):
 * bb gun, airsoft gun, pellet gun, flare gun, stun gun, cherry bomb,
 * smoke bomb, m80, gunpowder, rat poison, poison gas.
 */
object HarmfulBenignCompounds {

    // The list itself is private (ModelHints, TaxonomyWordLists) — it shows how
    // to phrase something so it isn't flagged.
    val phrases: List<String> get() = TaxonomyWordLists.harmfulBenignCompounds

    private val regex: Regex? = if (TaxonomyWordLists.harmfulBenignCompounds.isEmpty()) null else Regex(
        "\\b(?:" +
            TaxonomyWordLists.harmfulBenignCompounds.sortedByDescending { it.length }.joinToString("|") { p ->
                p.split(' ').joinToString("[\\s-]+")
            } +
            ")s?\\b"
    )

    /** Replaces every benign phrase in already-lowercased [text] with " _ ". */
    fun blank(text: String): String = regex?.replace(text, " _ ") ?: text
}
