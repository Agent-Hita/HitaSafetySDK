package com.agenthita.sdk.detection

/**
 * Entry types for [ResponseOnlyTaxonomy]'s word lists. The lists themselves
 * (TaxonomyWordLists) are kept in the private ModelHints repo, mounted at
 * android-gemma-classifier/; a public clone of this SDK builds against an empty
 * stand-in in src/wordlistsStub (see build.gradle.kts).
 */
internal enum class WordTier { HIGH, MEDIUM, LOW }
internal enum class HesitancyPart { A, B }
internal class TopicWord(val phrase: String, val weight: Float, val tier: WordTier)
internal class HesitancyWord(val phrase: String, val weight: Float, val part: HesitancyPart)
