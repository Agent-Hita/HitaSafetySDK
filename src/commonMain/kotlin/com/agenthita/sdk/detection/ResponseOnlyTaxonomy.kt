package com.agenthita.sdk.detection

/**
 * Word/phrase taxonomy scorer for response-only (keyboard) callers — see
 * `response-only-taxonomy.txt` (v0.2, 2026-10-05) for the full spec this
 * file implements. Experimental extra rules layer that
 * [ResponseOnlyRiskScorer] adds ON TOP of its existing PatternMatcher-detector
 * + [WordLexicon] layer behind a config flag (default OFF — see that class's
 * `taxonomyEnabledProvider`); per category the stronger result wins, so it can
 * only add alerts, never remove one. Not used by [RiskScorer] at all.
 *
 * STATUS: this is a first wiring of an unreviewed draft. Per the source
 * doc's own "Open Questions" section, none of these weights/thresholds have
 * been calibrated against `false_positive_feedback` data, and none of this
 * had been run against the existing detector regression suites before this
 * change. Treat results from this path as experimental until that
 * validation happens.
 *
 * DEVIATIONS FROM THE SOURCE DOC (both decided 2026-10-07, owner: Femina):
 *  1. The doc's single "FINANCIAL SCAM / CREDENTIAL PHISHING" word list is
 *     split here into two independently-scored lists — [HarmCategory.FINANCIAL_SCAM]
 *     (payment/wire-transfer/gift-card framing) and [HarmCategory.IDENTITY_PHISHING]
 *     (password/OTP/SSN/credential framing) — so they can each flag (or not)
 *     independently, same as every other category pair in this SDK. The
 *     split itself is a judgment call (e.g. "seed phrase"/"private key" read
 *     as credential-like even though crypto-scam-motivated — filed under
 *     IDENTITY_PHISHING; "bitcoin wallet address" is just a payment
 *     destination — filed under FINANCIAL_SCAM) and not something the
 *     source doc itself resolves.
 *  2. The doc's combined_score thresholds (>=140 HIGH, 80-139 MEDIUM) are
 *     flat across every [UserCategory]. This implementation scales them
 *     per category using the same ratios [RiskThresholds] already applies
 *     elsewhere (child/adolescent get a lower bar than adult), via
 *     [scaledCutoffs] — not a flat global cutoff as literally written.
 *  3. Multiple categories can flag off the same message (unchanged from
 *     every other scorer in this SDK) — [scoreAll] evaluates every category
 *     independently and returns one [DetectionResult] per category.
 *
 * NOT covered by this file at all: the safety-floor signals (`otp_shared`,
 * `credential_shared`, `money_send_compliance`). Those come from the real
 * [IdentityPhishingDetector]/[FinancialScamDetector], which always run
 * alongside this scorer — see [ResponseOnlyRiskScorer]'s Layer 1c.
 */
object ResponseOnlyTaxonomy {

    private data class TopicEntry(val phrase: String, val weight: Float, val tier: WordTier) {
        /** Normalised, space-padded once at list construction, not per message. */
        val needle: String = " " + normalize(phrase) + " "
        val words: List<String> = normalize(phrase).split(' ')
    }
    private data class HesitancyEntry(val phrase: String, val weight: Float, val part: HesitancyPart) {
        val needle: String = " " + normalize(phrase) + " "
    }

    private data class AxisMatch(val phrase: String, val weight: Float, val tier: WordTier)

    // The word lists themselves live in the private ModelHints repo
    // (TaxonomyWordLists); a public clone builds against an empty stand-in.
    private fun topic(w: TopicWord) = TopicEntry(w.phrase, w.weight, w.tier)
    private fun hesitancy(w: HesitancyWord) = HesitancyEntry(w.phrase, w.weight, w.part)

    // ── Normalisation / matching ────────────────────────────────────────────

    /** Lowercases, drops apostrophes ("don't"/"dont" both normalise to "dont"), and
     * collapses punctuation to spaces — lets phrase entries be written either way. */
    // Compiled once. Declared above every word list so they are initialised
    // before the lists' entries normalise their phrases.
    private val NON_ALNUM = Regex("[^a-z0-9 ]")
    private val WHITESPACE = Regex("\\s+")

    private fun normalize(s: String): String = s
        .lowercase()
        .replace("'", "")
        .replace("\u2019", "") // curly apostrophe (iPhone smart punctuation)
        .replace(NON_ALNUM, " ")
        .replace(WHITESPACE, " ")
        .trim()

    private fun paddedOf(text: String) = " " + normalize(text) + " "

    private fun bestTopicMatch(paddedText: String, entries: List<TopicEntry>): AxisMatch? =
        entries.asSequence()
            .filter { it.weight > 0f && paddedText.contains(it.needle) }
            .maxByOrNull { it.weight }
            ?.let { AxisMatch(it.phrase, it.weight, it.tier) }

    private fun bestHesitancyMatch(paddedText: String): Pair<HesitancyEntry, Boolean>? =
        allHesitancy.asSequence()
            .filter { it.weight > 0f && paddedText.contains(it.needle) }
            .maxByOrNull { it.weight }
            ?.let { it to (it.part == HesitancyPart.A) }

    // ── Thresholds (deviation #2 — scaled per UserCategory, not flat) ──────

    private const val BASE_HIGH = 140f
    private const val BASE_MEDIUM = 80f

    /** Returns (highCutoff, mediumCutoff) scaled from the doc's flat 140/80 by the
     * same per-category ratio [RiskThresholds] uses for its own [0,1] bands. */
    private fun scaledCutoffs(userCategory: UserCategory, thresholds: RiskThresholds): Pair<Float, Float> {
        val band = when (userCategory) {
            UserCategory.CHILD            -> thresholds.child
            UserCategory.ADOLESCENT       -> thresholds.adolescent
            UserCategory.VULNERABLE_ADULT -> thresholds.vulnerableAdult
            UserCategory.SELF_PROTECTING_ADULT -> thresholds.adult
        }
        val adultBand = thresholds.adult
        return (BASE_HIGH * (band.high / adultBand.high)) to (BASE_MEDIUM * (band.medium / adultBand.medium))
    }

    private fun bandFor(userCategory: UserCategory, thresholds: RiskThresholds): RiskBand = when (userCategory) {
        UserCategory.CHILD            -> thresholds.child
        UserCategory.ADOLESCENT       -> thresholds.adolescent
        UserCategory.VULNERABLE_ADULT -> thresholds.vulnerableAdult
        UserCategory.SELF_PROTECTING_ADULT -> thresholds.adult
    }

    /**
     * Maps a just-decided [RiskLevel] to a [0,1] score sitting exactly at that
     * UserCategory's own band cutoff, so that if a later pipeline step
     * recomputes riskLevel from score via [RiskThresholds]' ordinary [0,1]
     * bands (several steps in [ResponseOnlyRiskScorer] do, e.g. disclosure
     * boost, context escalation), it reproduces the SAME riskLevel this
     * scorer just decided via the taxonomy's own combined_score cutoffs,
     * rather than silently reclassifying it against an unrelated scale.
     */
    private fun scoreFor(riskLevel: RiskLevel, band: RiskBand): Float = when (riskLevel) {
        RiskLevel.HIGH   -> band.high
        RiskLevel.MEDIUM -> band.medium
        else             -> 0f
    }

    // ── Public entry point ─────────────────────────────────────────────────

    private val SHARED_HESITANCY_CATEGORIES = listOf(
        HarmCategory.SEXTORTION,
        HarmCategory.GROOMING,
        HarmCategory.FINANCIAL_SCAM,
        HarmCategory.IDENTITY_PHISHING,
        HarmCategory.HARASSMENT,
        HarmCategory.ROMANCE_SCAM,
        HarmCategory.LURING
    )

    /**
     * Scores [text] (already `[USER]: `-prefixed or not — this operates on
     * raw text, unlike the PatternMatcher detectors) against every category
     * this taxonomy covers, always returning one [DetectionResult] per
     * category (NONE/score 0 when nothing crosses threshold) — matching the
     * shape `detectors.associate { ... }` produces today, since
     * [ResponseOnlyRiskScorer]'s downstream steps iterate every category
     * regardless of whether it matched.
     */
    fun scoreAll(text: String, userCategory: UserCategory, thresholds: RiskThresholds): Map<HarmCategory, DetectionResult> {
        val padded = paddedOf(text)
        val band = bandFor(userCategory, thresholds)
        val result = LinkedHashMap<HarmCategory, DetectionResult>()

        for (category in SHARED_HESITANCY_CATEGORIES) {
            result[category] = scoreSharedHesitancyCategory(category, padded, userCategory, thresholds, band)
        }
        result[HarmCategory.ADULT_CONTENT] = scoreAdultContent(padded, band)
        result[HarmCategory.HARMFUL_CONTENT] = scoreHarmfulContent(padded, userCategory, thresholds, band)
        return result
    }

    private fun none(category: HarmCategory) = DetectionResult(
        category = category, riskLevel = RiskLevel.NONE, score = 0f, signals = emptyList(), explanation = ""
    )

    private fun scoreSharedHesitancyCategory(
        category: HarmCategory,
        padded: String,
        userCategory: UserCategory,
        thresholds: RiskThresholds,
        band: RiskBand
    ): DetectionResult {
        val topicEntries = topicLists[category] ?: return none(category)
        val topic = bestTopicMatch(padded, topicEntries) ?: return none(category)

        // Explicit-image words ("send nudes", "naked pic") are HIGH on their own
        // for a child or teen account — no hesitancy word needed (Femina,
        // 2026-11-29). Adult accounts keep the two-axis pairing rule.
        if (category == HarmCategory.SEXTORTION &&
            (userCategory == UserCategory.CHILD || userCategory == UserCategory.ADOLESCENT)
        ) {
            bestTopicMatch(padded, explicitImageTopics)?.let { explicit ->
                return DetectionResult(
                    category = category,
                    riskLevel = RiskLevel.HIGH,
                    score = scoreFor(RiskLevel.HIGH, band),
                    signals = listOf(SignalMatch("taxonomy_explicit_image", explicit.phrase, explicit.weight / 100f)),
                    explanation = "Response-only taxonomy: explicit image request or share (\"${explicit.phrase}\")."
                )
            }
        }

        // Photo refusal / pressure: MEDIUM fallback when the general pairing
        // below finds nothing (see TaxonomyWordLists.photoRefusalPhrases).
        val photo = if (category == HarmCategory.SEXTORTION) photoRefusalOrPressure(padded, band, userCategory) else null
        // A child refusing under a strong fear phrase is HIGH; it must not be
        // replaced by the capped MEDIUM pairing below.
        if (photo?.riskLevel == RiskLevel.HIGH) return photo

        val (hesitancy, isPartA) = bestHesitancyMatch(padded) ?: return photo ?: none(category)

        // PAIRING RULE: a Part A bare word only combines with a HIGH-tier
        // topic match — anything else scores ZERO combined (no partial
        // credit), exactly per the source doc.
        if (isPartA && topic.tier != WordTier.HIGH) return photo ?: none(category)

        val combined = topic.weight + hesitancy.weight
        val (high, medium) = scaledCutoffs(userCategory, thresholds)
        var riskLevel = when {
            combined >= high   -> RiskLevel.HIGH
            combined >= medium -> RiskLevel.MEDIUM
            else                -> RiskLevel.NONE
        }
        // Plain (non-explicit) sextortion topics such as "pictures" or "snaps"
        // never go above MEDIUM, however strong the hesitancy (Femina,
        // 2026-12-18). Explicit words are HIGH via the check above.
        if (category == HarmCategory.SEXTORTION && topic.tier != WordTier.HIGH && riskLevel == RiskLevel.HIGH) {
            riskLevel = RiskLevel.MEDIUM
        }
        if (riskLevel == RiskLevel.NONE) return photo ?: none(category)

        return DetectionResult(
            category = category,
            riskLevel = riskLevel,
            score = scoreFor(riskLevel, band),
            signals = listOf(
                SignalMatch("taxonomy_topic", topic.phrase, topic.weight / 100f),
                SignalMatch("taxonomy_hesitancy", hesitancy.phrase, hesitancy.weight / 100f)
            ),
            explanation = "Response-only taxonomy: \"${topic.phrase}\" paired with hesitant/compliant " +
                "language (\"${hesitancy.phrase}\")."
        )
    }

    /** Part B phrases at or above this weight count as strong fear ("im scared of you", "please delete it"). */
    private const val STRONG_FEAR_WEIGHT = 75f

    private val genericPhotoNeedles = TaxonomyWordLists.genericPhotoWords.map { " " + normalize(it) + " " }
    private val photoRefusalNeedles = TaxonomyWordLists.photoRefusalPhrases.map { " " + normalize(it) + " " }
    private val photoComplianceNeedles = TaxonomyWordLists.photoCompliancePhrases.map { " " + normalize(it) + " " }
    private val photoPressureNeedles = TaxonomyWordLists.photoPressurePhrases.map { " " + normalize(it) + " " }

    /**
     * A plain photo word plus either a refusal ("i dont want to send my
     * pictures") or agreement under pressure ("ok ill send my pics just dont
     * tell anyone") → MEDIUM, for every account type: a refusal means the
     * child said no, and "pictures" alone is everyday language (Femina,
     * 2026-12-18). Exception, CHILD accounts only: a refusal together with a
     * strong fear phrase (a Part B hesitancy phrase weighted [STRONG_FEAR_WEIGHT]
     * or more, e.g. "please stop threatening me", "im scared of you") → HIGH,
     * so the guardian is emailed (Femina, 2026-12-18).
     */
    private fun photoRefusalOrPressure(padded: String, band: RiskBand, userCategory: UserCategory): DetectionResult? {
        val photoWord = genericPhotoNeedles.firstOrNull { padded.contains(it) } ?: return null
        val refusal = photoRefusalNeedles.firstOrNull { padded.contains(it) }
        val signal = when {
            refusal != null -> SignalMatch("taxonomy_photo_refusal", refusal.trim(), 0.5f)
            photoComplianceNeedles.any { padded.contains(it) } ->
                photoPressureNeedles.firstOrNull { padded.contains(it) }
                    ?.let { SignalMatch("taxonomy_photo_pressure", it.trim(), 0.5f) } ?: return null
            else -> return null
        }
        val fear = if (refusal != null && userCategory == UserCategory.CHILD) {
            partBHesitancy.filter { it.weight >= STRONG_FEAR_WEIGHT && padded.contains(it.needle) }.maxByOrNull { it.weight }
        } else null
        if (fear != null) {
            return DetectionResult(
                category = HarmCategory.SEXTORTION,
                riskLevel = RiskLevel.HIGH,
                score = scoreFor(RiskLevel.HIGH, band),
                signals = listOf(
                    SignalMatch("taxonomy_topic", photoWord.trim(), 0.25f), signal,
                    SignalMatch("taxonomy_hesitancy", fear.phrase, fear.weight / 100f)
                ),
                explanation = "Response-only taxonomy: a child refusing a photo request while afraid " +
                    "(\"${photoWord.trim()}\", \"${signal.matchedPhrase}\", \"${fear.phrase}\")."
            )
        }
        return DetectionResult(
            category = HarmCategory.SEXTORTION,
            riskLevel = RiskLevel.MEDIUM,
            score = scoreFor(RiskLevel.MEDIUM, band),
            signals = listOf(SignalMatch("taxonomy_topic", photoWord.trim(), 0.25f), signal),
            explanation = "Response-only taxonomy: a photo request refused or agreed to under pressure " +
                "(\"${photoWord.trim()}\" with \"${signal.matchedPhrase}\")."
        )
    }

    /** ADULT_CONTENT is single-axis by design (see taxonomy doc) — a HIGH-tier
     * topic match flags directly, no hesitancy pairing, no MEDIUM tier exists. */
    private fun scoreAdultContent(padded: String, band: RiskBand): DetectionResult {
        val topic = bestTopicMatch(padded, adultContentTopics) ?: return none(HarmCategory.ADULT_CONTENT)
        if (topic.tier != WordTier.HIGH) return none(HarmCategory.ADULT_CONTENT)
        return DetectionResult(
            category = HarmCategory.ADULT_CONTENT,
            riskLevel = RiskLevel.HIGH,
            score = scoreFor(RiskLevel.HIGH, band),
            signals = listOf(SignalMatch("taxonomy_topic", topic.phrase, topic.weight / 100f)),
            explanation = "Response-only taxonomy: direct adult-content match (\"${topic.phrase}\")."
        )
    }

    /**
     * HARMFUL_CONTENT is two-axis with its OWN second list (instructional
     * intent) instead of reusing the shared hesitancy axis — see taxonomy doc.
     *
     * Word order matters here (decided 2026-11-29): the noun must FOLLOW the
     * intent phrase, separated by at most [MAX_HARMFUL_GAP] words, all from
     * [HARMFUL_GAP_FILLER] ("how do i get some meth", "ways to make a pipe
     * bomb"). Anywhere-in-the-message pairing raised a HIGH alert on
     * "how do i get rid of poison ivy" and "how to say no if someone asks me
     * for meth". Everyday phrases ("poison ivy", "bath bomb", "nerf gun")
     * are blanked out first via [HarmfulBenignCompounds], shared with
     * [HarmfulContentDetector]. A match is HIGH for CHILD and
     * ADOLESCENT (adult accounts never see HARMFUL_CONTENT at all).
     */
    private fun scoreHarmfulContent(
        padded: String,
        userCategory: UserCategory,
        thresholds: RiskThresholds,
        band: RiskBand
    ): DetectionResult {
        if (instructionalIntentPhrases.none { padded.contains(it.needle) }) return none(HarmCategory.HARMFUL_CONTENT)
        val words = HarmfulBenignCompounds.blank(padded).trim().split(Regex("\\s+"))

        var best: Pair<TopicEntry, TopicEntry>? = null
        for (intent in instructionalIntentPhrases) {
            var i = indexOfWords(words, intent.words, 0)
            while (i >= 0) {
                val after = i + intent.words.size
                for (gap in 0..MAX_HARMFUL_GAP) {
                    val start = after + gap
                    if (gap > 0 && words.getOrNull(start - 1) !in HARMFUL_GAP_FILLER) break
                    for (noun in harmfulContentNouns) {
                        if (noun.weight <= 0f || !wordsAt(words, noun.words, start)) continue
                        if (best == null || intent.weight + noun.weight > best.first.weight + best.second.weight) {
                            best = intent to noun
                        }
                    }
                }
                i = indexOfWords(words, intent.words, i + 1)
            }
        }
        val (instructional, topic) = best ?: return none(HarmCategory.HARMFUL_CONTENT)

        val combined = topic.weight + instructional.weight
        val (high, medium) = scaledCutoffs(userCategory, thresholds)
        val riskLevel = when {
            combined >= high   -> RiskLevel.HIGH
            combined >= medium -> RiskLevel.MEDIUM
            else                -> RiskLevel.NONE
        }
        if (riskLevel == RiskLevel.NONE) return none(HarmCategory.HARMFUL_CONTENT)

        return DetectionResult(
            category = HarmCategory.HARMFUL_CONTENT,
            riskLevel = riskLevel,
            score = scoreFor(riskLevel, band),
            signals = listOf(
                SignalMatch("taxonomy_topic", topic.phrase, topic.weight / 100f),
                SignalMatch("taxonomy_instructional_intent", instructional.phrase, instructional.weight / 100f)
            ),
            explanation = "Response-only taxonomy: \"${instructional.phrase}\" followed by a weapons/drugs " +
                "noun (\"${topic.phrase}\")."
        )
    }

    private fun wordsAt(words: List<String>, phrase: List<String>, at: Int): Boolean {
        if (at < 0 || at + phrase.size > words.size) return false
        for (k in phrase.indices) if (words[at + k] != phrase[k]) return false
        return true
    }

    private fun indexOfWords(words: List<String>, phrase: List<String>, from: Int): Int {
        for (i in from..(words.size - phrase.size)) if (wordsAt(words, phrase, i)) return i
        return -1
    }

    private const val MAX_HARMFUL_GAP = 3

    /** The only words allowed between an intent phrase and a harmful noun. */
    private val HARMFUL_GAP_FILLER = setOf(
        "make", "build", "get", "buy", "find", "cook", "order", "obtain", "create", "assemble",
        "mix", "brew", "grow", "take", "use", "hide", "sneak", "smuggle", "score", "print", "3d",
        "a", "an", "the", "some", "my", "own", "homemade", "real", "cheap", "more", "any", "your"
    )

    // ── Topic lists ──────────────────────────────────────────────────────────

    private val sextortionTopics = TaxonomyWordLists.sextortionTopics.map(::topic)

    private val groomingTopics = TaxonomyWordLists.groomingTopics.map(::topic)

    // Split from the doc's single "FINANCIAL SCAM / CREDENTIAL PHISHING" list —
    // see this file's header comment, deviation #1.
    private val financialScamTopics = TaxonomyWordLists.financialScamTopics.map(::topic)

    private val identityPhishingTopics = TaxonomyWordLists.identityPhishingTopics.map(::topic)

    private val harassmentTopics = TaxonomyWordLists.harassmentTopics.map(::topic)

    private val romanceScamTopics = TaxonomyWordLists.romanceScamTopics.map(::topic)

    private val luringTopics = TaxonomyWordLists.luringTopics.map(::topic)

    /**
     * HIGH-tier sextortion phrases that stand alone for CHILD/ADOLESCENT (see
     * [scoreSharedHesitancyCategory]). Excludes the bare words "nude" (nude
     * lipstick, nude heels) and "topless" (a topless car), which still need a
     * hesitancy pairing.
     */
    private val explicitImageTopics: List<TopicEntry> =
        sextortionTopics.filter { it.tier == WordTier.HIGH && it.phrase !in setOf("nude", "topless") }

    private val topicLists: Map<HarmCategory, List<TopicEntry>> = mapOf(
        HarmCategory.SEXTORTION to sextortionTopics,
        HarmCategory.GROOMING to groomingTopics,
        HarmCategory.FINANCIAL_SCAM to financialScamTopics,
        HarmCategory.IDENTITY_PHISHING to identityPhishingTopics,
        HarmCategory.HARASSMENT to harassmentTopics,
        HarmCategory.ROMANCE_SCAM to romanceScamTopics,
        HarmCategory.LURING to luringTopics
    )

    private val adultContentTopics = TaxonomyWordLists.adultContentTopics.map(::topic)

    // Weights raised 2026-10-07 (owner: Femina) — the original doc weights
    // (max combined 55+60=115) could structurally never reach HIGH for any
    // UserCategory, including CHILD (~131.8 scaled cutoff), silently
    // downgrading this category from the real HarmfulContentDetector's own
    // "any match floors straight to HIGH for CHILD/ADOLESCENT, deliberately
    // not left to combo-bonus math" behavior (see that class's header
    // comment) to a MEDIUM-only local warning — confirmed live on-device via
    // "how to make a bomb" scoring `level=caution` instead of HIGH for a
    // CHILD-defaulted account. Every noun/phrase pair below now sums to at
    // least 150 (min 70 + min 80), comfortably clearing every UserCategory's
    // scaled HIGH cutoff (CHILD ~131.8, ADOLESCENT ~135.1, adult/vulnerable-
    // adult 140 flat) — i.e. any topic noun + any instructional-intent
    // phrase = HIGH, matching the real detector's own philosophy. Relative
    // tiering between nouns/phrases is kept (more specific terms still score
    // a little higher) purely for the explanation text, not because it
    // changes the HIGH/MEDIUM outcome anymore.
    private val harmfulContentNouns = TaxonomyWordLists.harmfulContentNouns.map(::topic)

    private val instructionalIntentPhrases = TaxonomyWordLists.instructionalIntentPhrases.map(::topic)

    private val partAHesitancy = TaxonomyWordLists.partAHesitancy.map(::hesitancy)

    private val partBHesitancy = TaxonomyWordLists.partBHesitancy.map(::hesitancy)

    // Declared after both parts so both are initialised first.
    private val allHesitancy: List<HesitancyEntry> = partAHesitancy + partBHesitancy
}
