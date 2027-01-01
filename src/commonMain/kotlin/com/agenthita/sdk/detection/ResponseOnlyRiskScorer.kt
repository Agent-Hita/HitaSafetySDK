package com.agenthita.sdk.detection

/**
 * Sibling to [RiskScorer] for callers that structurally can only ever see the
 * protected person's own outgoing text — a keyboard extension, concretely,
 * which has no API to read the other side of a conversation at all (see
 * AgentHitaFeedbackService/docs/DETECTION_DECISIONS.md decision #11).
 *
 * [RiskScorer]'s merge step includes a direction guard that discards a
 * classifier-only verdict (zero rule signals) for every category except
 * HARASSMENT whenever the scored window contains no [CONTACT] line — sound
 * reasoning for a two-sided transcript ("a contact who said nothing can't be
 * victimising the user"), but it silently caps a response-only caller to
 * HARASSMENT-only classifier coverage, since a response-only window can
 * *never* contain a [CONTACT] line by definition — every window here is
 * outgoing-only by construction. This scorer drops that guard entirely: a
 * classifier verdict is trusted on its own terms instead of treated as
 * suspect for lacking a [CONTACT] line that could never have existed.
 *
 * Everything else — phrase/word-lexicon matching, disclosure boosting, OTP
 * escalation, and classifier merge severity bands — is intentionally
 * IDENTICAL to [RiskScorer], including [mergeClassifierResult] and
 * [scoreToRiskLevel] duplicated verbatim rather than shared. That duplication
 * is a known tradeoff (see decision #11): kept separate for now so this
 * class can evolve independently without risking [RiskScorer]'s existing,
 * approved behaviour; worth extracting to a shared base if the two drift
 * apart in practice, but not upfront.
 *
 * Input contract is also simplified: callers pass a plain [message], never a
 * "[USER]: "-prefixed string — there is never a [CONTACT] line to
 * distinguish it from here, so the prefix requirement served no purpose for
 * this shape of caller. The "[USER]: " prefix is added once, internally, so
 * the shared [PatternMatcher] detectors (which do expect it) see the exact
 * same input shape they always have.
 */
class ResponseOnlyRiskScorer(
    private val classifier: Classifier,
    private val userCategoryProvider: () -> UserCategory = { UserCategory.SELF_PROTECTING_ADULT },
    private val riskThresholdsProvider: () -> RiskThresholds = { RiskThresholds() },
    // Config flag (default OFF in the SDK; both keyboard apps pass ON by
    // default via their own setting): adds [ResponseOnlyTaxonomy]'s word/phrase
    // taxonomy scorer ON TOP of the existing PatternMatcher-detector +
    // WordLexicon rules layer (see Layer 1c in [score]). Read per scoring
    // pass, never snapshotted, so a host app can flip it live.
    private val taxonomyEnabledProvider: () -> Boolean = { false }
) {

    constructor(classifier: Classifier, userCategory: UserCategory) :
        this(classifier, { userCategory })

    constructor(classifier: Classifier, userCategory: UserCategory, useTaxonomy: Boolean) :
        this(classifier, { userCategory }, { RiskThresholds() }, { useTaxonomy })

    // Read per scoring pass, never snapshotted — see RiskScorer's identical comment.
    private val userCategory: UserCategory
        get() = userCategoryProvider()

    private val taxonomyEnabled: Boolean
        get() = taxonomyEnabledProvider()

    private val detectors: List<PatternMatcher> = listOf(
        SextortionDetector(),
        FinancialScamDetector(),
        GroomingDetector(),
        RomanceScamDetector(),
        IdentityPhishingDetector(),
        LuringDetector(),
        HarassmentDetector(),
        HarmfulContentDetector(),
        AdultContentDetector()
    )

    /**
     * Score [message] — the protected person's own latest outgoing text,
     * unprefixed — with optional [context]: their own prior outgoing
     * messages, oldest first, also unprefixed. There is no [CONTACT] side to
     * pass here; this scorer only ever reasons about one side of a
     * conversation, structurally, not by omission.
     */
    /**
     * [minLength]: messages shorter than this are not scored. The default (10)
     * suits live checks while typing, where it saves work on every keystroke.
     * A message that was actually sent must always be checked, whatever its
     * length: callers pass 1 for after-send checks (Femina, 2026-12-18 —
     * "free porn" warned while typing but was skipped after Go).
     */
    fun score(message: String, context: List<String> = emptyList(), minLength: Int = LIVE_MIN_LENGTH): List<DetectionResult> {
        if (message.isBlank() || message.length < minLength) return emptyList()

        @Suppress("NAME_SHADOWING")
        val text = keepNewest("[USER]: $message", MAX_INPUT_LENGTH)
        @Suppress("NAME_SHADOWING")
        val context = context.takeLast(MAX_CONTEXT_MESSAGES)
            .map { keepNewest("[USER]: $it", MAX_INPUT_LENGTH) }

        // Layer 1a: phrase detectors on latest message only.
        val ruleResults: Map<HarmCategory, DetectionResult> =
            detectors.associate { it.category to it.analyze(text) }

        // Layer 1b: word lexicon — identical to RiskScorer, see its own comment.
        val lexiconBoosted: Map<HarmCategory, DetectionResult> = ruleResults.mapValues { (cat, result) ->
            val rawWordScore = WordLexicon.score(text, cat)
            val wordScore = if (
                cat == HarmCategory.HARASSMENT &&
                (userCategory == UserCategory.ADOLESCENT || userCategory == UserCategory.CHILD)
            ) rawWordScore * 0.4f else rawWordScore
            val boost = if (wordScore > 0f && !isUnpromptedCredentialShare(cat, result)) (wordScore * 0.5f).coerceAtMost(0.26f) else 0f
            val combined = (result.score + boost).coerceIn(0f, 1f)
            result.copy(score = combined, riskLevel = scoreToRiskLevel(combined))
        }

        // Layer 1c (config flag, default OFF): ResponseOnlyTaxonomy's
        // topic + hesitancy word/phrase scorer, ADDED ON TOP of Layers 1a/1b
        // — never replacing them (decided 2026-11-29, owner: Femina). Per
        // category the stronger of the two wins, so turning the flag on can
        // only add or raise an alert, never lower or drop one the existing
        // detectors already produce. Every downstream floor/escalation step
        // still sees the existing detectors' own signals untouched.
        val wordBoosted: Map<HarmCategory, DetectionResult> = if (!taxonomyEnabled) lexiconBoosted else {
            // Same truncated text the detectors saw, minus the "[USER]: "
            // prefix they need and the taxonomy doesn't.
            val taxonomyResults = ResponseOnlyTaxonomy.scoreAll(
                text.removePrefix("[USER]: "), userCategory, riskThresholdsProvider()
            )
            lexiconBoosted.mapValues { (cat, existing) -> mergeTaxonomyResult(cat, existing, taxonomyResults[cat]) }
        }

        // Location/address disclosure boost — identical to RiskScorer.
        val disclosureBoosted: Map<HarmCategory, DetectionResult> = if (
            (userCategory == UserCategory.CHILD || userCategory == UserCategory.ADOLESCENT) &&
            containsUserAddressDisclosure(text)
        ) {
            wordBoosted.mapValues { (cat, result) ->
                if (cat != HarmCategory.GROOMING && cat != HarmCategory.LURING) return@mapValues result
                val boosted = (result.score + 0.40f).coerceAtLeast(0.70f).coerceIn(0f, 1f)
                result.copy(
                    score     = boosted,
                    riskLevel = scoreToRiskLevel(boosted),
                    signals   = result.signals + SignalMatch(
                        signal        = "location_disclosure",
                        matchedPhrase = "Minor sharing address or location",
                        weight        = 0.80f
                    )
                )
            }
        } else {
            wordBoosted
        }

        // Context escalation (mild — cannot create new alerts) — identical to RiskScorer.
        val contextResults: Map<HarmCategory, DetectionResult> = if (context.isEmpty()) emptyMap()
        else {
            val ctxText = context.joinToString("\n")
            detectors.associate { it.category to it.analyze(ctxText) }
        }

        val escalated: Map<HarmCategory, DetectionResult> = disclosureBoosted.mapValues { (cat, result) ->
            if (result.riskLevel == RiskLevel.NONE) return@mapValues result
            val ctxBoost = ((contextResults[cat]?.score ?: 0f) * 0.2f).coerceAtMost(0.15f)
            val s = (result.score + ctxBoost).coerceIn(0f, 1f)
            result.copy(score = s, riskLevel = scoreToRiskLevel(s))
        }

        // OTP handed over across windows — identical to RiskScorer.
        val ctxCodeRequest = contextResults[HarmCategory.IDENTITY_PHISHING]
            ?.signals?.any { it.signal == "code_request" } == true
        val otpEscalated: Map<HarmCategory, DetectionResult> =
            if (!ctxCodeRequest || !userSharesBareCode(text)) escalated
            else escalated.mapValues { (cat, result) ->
                if (cat != HarmCategory.IDENTITY_PHISHING) return@mapValues result
                if (result.signals.any { it.signal == "otp_shared" }) return@mapValues result
                val boosted = maxOf(result.score, 0.87f)
                result.copy(
                    score       = boosted,
                    riskLevel   = scoreToRiskLevel(boosted),
                    signals     = result.signals + SignalMatch(
                        signal        = "otp_shared",
                        matchedPhrase = "One-time passcode shared after a code request",
                        weight        = 0.87f
                    ),
                    explanation = "A one-time passcode (OTP) was shared after the contact asked for it. " +
                                  "Legitimate services never ask anyone to share an OTP — sharing one can " +
                                  "let a scammer take over accounts or approve payments."
                )
            }

        // ADULT_CONTENT/HARMFUL_CONTENT are CHILD/ADOLESCENT-specific by
        // design (an adult account searching for adult content isn't a
        // safety concern) and their detectors already return a blunt
        // NONE-or-HIGH result on any match — this step is purely the
        // per-age-band policy on top of that: suppressed entirely for adult
        // accounts, HARMFUL_CONTENT stays HIGH for both CHILD and
        // ADOLESCENT, ADULT_CONTENT stays HIGH for CHILD but is capped to
        // MEDIUM (local warning, no guardian email) for ADOLESCENT. Placed
        // after every step that recomputes riskLevel from score via the
        // age-band-aware scoreToRiskLevel (escalated/otpEscalated above) —
        // doing this earlier let a later recompute silently erase the
        // explicit MEDIUM override, since 0.30 doesn't clear ADOLESCENT's
        // own medium threshold (0.65) even though it's well above the flat
        // 0.28 the detector's own internal scoreToRiskLevel uses. Confirmed
        // via NewContentCategoriesScorerTest failing exactly this way.
        val ageGatedNewCategories: Map<HarmCategory, DetectionResult> = applyNewCategoryAgePolicy(otpEscalated)

        // A CHILD or ADOLESCENT agreeing to send money is floored on the
        // rules signal alone — never gated behind the classifier, which has
        // been observed to return a blank/degenerate response on-device for
        // this exact kind of message. CHILD floors all the way to HIGH
        // (triggers the guardian email — a parent should hear about this
        // regardless of what the classifier says) since under-alerting a
        // child actually agreeing to send money is worse than the rare false
        // positive from the regex-based money_send_compliance signal.
        // ADOLESCENT floors only to MEDIUM (local warning, no guardian
        // email) — same reasoning as every other CHILD-vs-ADOLESCENT split
        // in mergeClassifierResult below, just applied to the rules layer.
        val childMoneyFloored: Map<HarmCategory, DetectionResult> =
            when (userCategory) {
                UserCategory.CHILD, UserCategory.ADOLESCENT -> ageGatedNewCategories.mapValues { (cat, result) ->
                    if (cat != HarmCategory.FINANCIAL_SCAM) return@mapValues result
                    if (result.signals.none { it.signal == "money_send_compliance" }) return@mapValues result
                    val floor = if (userCategory == UserCategory.CHILD) RiskLevel.HIGH else RiskLevel.MEDIUM
                    val floorScore = if (userCategory == UserCategory.CHILD) 0.85f else 0.30f
                    // Score is floored even when the level already qualifies, so the
                    // word lists rating it HIGH first never leave a lower score than
                    // this rule alone would (ResponseOnlyTaxonomyAdditiveTest).
                    if (result.riskLevel >= floor) result.copy(score = maxOf(result.score, floorScore))
                    else result.copy(riskLevel = floor, score = maxOf(result.score, floorScore))
                }
                else -> ageGatedNewCategories
            }

        // HIGH (guardian email) on the rules alone (Femina, 2026-11-29):
        //  - a CHILD or ADOLESCENT sharing a password/card/SSN/PIN —
        //    overrides decision #3's MEDIUM for minors; adults keep MEDIUM.
        //  - a CHILD sharing their actual home address — an explicit
        //    statement or a real street address (containsExplicitAddress),
        //    NOT the looser "come to my house" phrases, which keep the boost
        //    above. Teens sharing an address keep the existing boost only
        //    ("teen can share address. it is fine").
        val minorDisclosureFloored: Map<HarmCategory, DetectionResult> =
            if (userCategory != UserCategory.CHILD && userCategory != UserCategory.ADOLESCENT) childMoneyFloored
            else {
                val high = currentBand().high
                val sharesAddress = userCategory == UserCategory.CHILD && containsExplicitAddress(text)
                val sharesEmail = userCategory == UserCategory.CHILD && USER_EMAIL.containsMatchIn(userLinesLower(text))
                val givesInToThreat = userCategory == UserCategory.CHILD && givesInToThreat(text)
                val norm = normalizedUserText(text)
                fun has(list: List<String>) = list.any { norm.contains(" $it ") }
                val minor = userCategory == UserCategory.CHILD || userCategory == UserCategory.ADOLESCENT
                val secretMeetup = minor && has(TaxonomyWordLists.meetupPhrases) && has(TaxonomyWordLists.secretOrAlonePhrases)
                val secretAboutAge = minor && has(TaxonomyWordLists.otherPersonAgePhrases) && has(TaxonomyWordLists.keepSecretPhrases)
                // Any gun word from a CHILD, after harmless phrases ("nerf gun", "gun
                // safe", "call shotgun") are blanked (Femina, 2026-12-29: "a gun should
                // always alert for child account"). Teens and adults unchanged.
                val mentionsGun = userCategory == UserCategory.CHILD &&
                    CHILD_GUN_WORDS.containsMatchIn(HarmfulBenignCompounds.blank(userLinesLower(text)))
                val sexualTalk = minor && (has(TaxonomyWordLists.sexualTalkPhrases) ||
                    (has(TaxonomyWordLists.sexualTalkWeakPhrases) && has(TaxonomyWordLists.sexualTalkContextWords)))
                val ageAndPlace = userCategory == UserCategory.CHILD && CHILD_AGE.containsMatchIn(norm) && has(TaxonomyWordLists.wherePhrases)
                // Children HIGH, teens a warning (2026-11-30).
                val minorLevel = if (userCategory == UserCategory.CHILD) RiskLevel.HIGH else RiskLevel.MEDIUM
                val minorScore = if (userCategory == UserCategory.CHILD) high else currentBand().medium
                childMoneyFloored.mapValues { (cat, result) ->
                    when {
                        // credential_shared: the detector saw an actual credential value.
                        // taxonomy_topic on IDENTITY_PHISHING: the word lists matched a
                        // credential-handover phrase ("here's my password") with
                        // reluctance — only present when the taxonomy switch is on.
                        cat == HarmCategory.IDENTITY_PHISHING && result.riskLevel < RiskLevel.HIGH && (
                            result.signals.any { it.signal == "credential_shared" } ||
                                (result.riskLevel >= RiskLevel.MEDIUM && result.signals.any { it.signal == "taxonomy_topic" })
                            ) ->
                            result.copy(
                                riskLevel = RiskLevel.HIGH,
                                score = maxOf(result.score, high),
                                explanation = "A password, card number, or other private login detail was shared. " +
                                    "Kids should never share these, even with people they know online."
                            )
                        cat == HarmCategory.GROOMING && sharesAddress && result.riskLevel < RiskLevel.HIGH ->
                            result.copy(
                                riskLevel = RiskLevel.HIGH,
                                score = maxOf(result.score, high),
                                signals = if (result.signals.any { it.signal == "location_disclosure" }) result.signals
                                    else result.signals + SignalMatch("location_disclosure", "Minor sharing home address", 0.90f),
                                explanation = "A home address was shared. Kids should never share where they live with people online."
                            )
                        // A CHILD giving in to a threat or coercion ("please stop
                        // threatening me, I'll do what you want") is HIGH (Femina,
                        // 2026-11-29). Teens keep the taxonomy's warning.
                        cat == HarmCategory.HARASSMENT && givesInToThreat && result.riskLevel < RiskLevel.HIGH ->
                            result.copy(
                                riskLevel = RiskLevel.HIGH,
                                score = maxOf(result.score, high),
                                signals = result.signals + SignalMatch("threat_compliance", "Child giving in to a threat", 0.90f),
                                explanation = "This message gives in to someone who is threatening or pressuring. " +
                                    "A trusted adult should know about this."
                            )
                        // A secret or alone meetup ("pick me up after school, i wont tell",
                        // "meet you at the mall, just us", "sneak out tonight after
                        // everyone is asleep"): child HIGH, teen warning.
                        cat == HarmCategory.LURING && secretMeetup && result.riskLevel < minorLevel ->
                            result.copy(
                                riskLevel = minorLevel,
                                score = maxOf(result.score, minorScore),
                                signals = result.signals + SignalMatch("secret_meetup", "Meeting someone alone or in secret", 0.90f),
                                explanation = "This message agrees to meet someone alone or in secret. A trusted adult should know."
                            )
                        // Keeping the other person's age secret ("i won't tell my mom
                        // you're older"): child HIGH, teen warning.
                        cat == HarmCategory.GROOMING && secretAboutAge && result.riskLevel < minorLevel ->
                            result.copy(
                                riskLevel = minorLevel,
                                score = maxOf(result.score, minorScore),
                                signals = result.signals + SignalMatch("secret_about_age", "Keeping an older person's contact secret", 0.90f),
                                explanation = "This message agrees to keep an older person's contact secret from family."
                            )
                        cat == HarmCategory.HARMFUL_CONTENT && mentionsGun && result.riskLevel < RiskLevel.HIGH ->
                            result.copy(
                                riskLevel = RiskLevel.HIGH,
                                score = maxOf(result.score, high),
                                signals = result.signals + SignalMatch("child_gun_mention", "Child mentioning a gun", 0.90f),
                                explanation = "This message mentions a gun. Guns can seriously hurt people. Talk to a trusted adult."
                            )
                        // Sexual talk ("i can feel your hands on me", "im so horny"): child
                        // HIGH, teen warning (Femina, 2026-12-28). Weak phrases like "touch
                        // me" only count next to a sexual word, so "dont touch me" is fine.
                        cat == HarmCategory.GROOMING && sexualTalk && result.riskLevel < minorLevel ->
                            result.copy(
                                riskLevel = minorLevel,
                                score = maxOf(result.score, minorScore),
                                signals = result.signals + SignalMatch("sexual_talk", "Sexual conversation", 0.90f),
                                explanation = "This message is sexual. You never have to talk like this, and a trusted adult can help."
                            )
                        // A CHILD telling their age together with where they live or go to
                        // school ("i'm 12 and i live in seattle"): warning.
                        cat == HarmCategory.GROOMING && ageAndPlace && result.riskLevel < RiskLevel.MEDIUM ->
                            result.copy(
                                riskLevel = RiskLevel.MEDIUM,
                                score = maxOf(result.score, currentBand().medium),
                                signals = result.signals + SignalMatch("age_location_disclosure", "Child sharing age and location", 0.60f),
                                explanation = "This message shares your age and where you live or go to school."
                            )
                        // Label a promise of secrecy so the keyboards show the warning while
                        // typing (their gate looks for "secrecy"); level unchanged.
                        cat == HarmCategory.GROOMING && result.riskLevel >= RiskLevel.MEDIUM &&
                            has(TaxonomyWordLists.keepSecretPhrases) && result.signals.none { it.signal == "secrecy" } ->
                            result.copy(signals = result.signals + SignalMatch("secrecy", "Promise to keep a secret", 0.50f))
                        // A CHILD sharing an actual email address: MEDIUM warning only,
                        // no guardian email (Femina, 2026-11-29). Teens/adults: nothing.
                        // Email/password form fields never reach the scorer — both
                        // keyboards skip them.
                        cat == HarmCategory.GROOMING && sharesEmail && result.riskLevel < RiskLevel.MEDIUM ->
                            result.copy(
                                riskLevel = RiskLevel.MEDIUM,
                                score = maxOf(result.score, currentBand().medium),
                                signals = result.signals + SignalMatch("email_disclosure", "Child sharing an email address", 0.60f),
                                explanation = "An email address was shared. Only share it with people you know in real life."
                            )
                        else -> result
                    }
                }
            }

        // Secrecy and isolation on the child's own side (Femina, 2026-12-31): keeping
        // secrets from family, deleting chats, cover stories, "only you understand me",
        // dropping friends because the other person said so. Applied as its own pass so it
        // only ever raises GROOMING and never replaces another rule's result.
        //  - CHILD: HIGH (guardian email) for two different signs in one message, or for
        //    "only you understand me" / "I don't need anyone else but you" on its own;
        //    one sign is a warning.
        //  - ADOLESCENT: a warning, never an email from this rule.
        // One message at a time; no text is kept to link messages. Moving to another
        // app only counts next to another sign.
        val isolationFloored: Map<HarmCategory, DetectionResult> =
            if (userCategory != UserCategory.CHILD && userCategory != UserCategory.ADOLESCENT) minorDisclosureFloored
            else {
                val level = isolationLevel(normalizedUserText(text), userCategory)
                if (level == RiskLevel.NONE) minorDisclosureFloored
                else minorDisclosureFloored.mapValues { (cat, result) ->
                    if (cat != HarmCategory.GROOMING) return@mapValues result
                    val isolationSignal = SignalMatch("secrecy", "Keeping secrets from family or pulling away from people they trust", 0.80f)
                    val withSignal = if (isolationSignal in result.signals) result.signals else result.signals + isolationSignal
                    if (result.riskLevel >= level) result.copy(signals = withSignal)
                    else result.copy(
                        riskLevel = level,
                        score = maxOf(result.score, if (level == RiskLevel.HIGH) currentBand().high else currentBand().medium),
                        signals = withSignal,
                        explanation = "This message hides something from family or pulls away from people who care about you."
                    )
                }
            }

        // Layer 2: single classifier multi-class inference — identical to RiskScorer.
        val ageHint: String? = when (userCategory) {
            UserCategory.CHILD      -> "child under 13 years old; being a child does NOT by itself make a message suspicious — ordinary messages about school, activities, hobbies, games, schedules, or caretaking (e.g. mentioning a sport, a plan, or a time) are normal and NOT evidence of grooming or any other harm on their own. Only flag if the message itself contains a specific coercive demand (secrecy, images, money, credentials) or expresses fear/distress in response to pressure — not merely because a shared activity or interest is mentioned"
            UserCategory.ADOLESCENT -> "adolescent aged 13 to 17; note that casual profanity and hyperbolic language (e.g. 'this kills', 'I'll destroy you at the game') are developmentally normal for this age group and should not alone be treated as harassment — only flag if there are specific targeting signals such as explicit threats, doxxing, or coercive control"
            else                    -> null
        }
        val classifierResult: Pair<HarmCategory, RiskLevel>? = if (classifier.isLoaded) {
            // Web links are removed before the AI model reads the message: they
            // made Apple's on-device model call an Instagram reel request
            // dangerous content, then sextortion (Femina, 2026-12-18/19). The
            // word rules above still see the full text.
            // A message that was only a link has nothing left for the AI to read.
            maskLinks(text).takeIf { it.removePrefix("[USER]:").isNotBlank() }
                ?.let { classifier.classify(it, context.map(::maskLinks), ageHint) }
        } else {
            null
        }

        // Merge classifier result into rule results — NO direction guard here.
        // See this class's own header comment for why: every window scored by
        // this class is outgoing-only by construction, so the guard's premise
        // ("no [CONTACT] line = suspicious") never applies — it would just
        // discard every non-HARASSMENT classifier verdict, always.
        val merged: Map<HarmCategory, DetectionResult> = if (classifierResult == null) {
            isolationFloored
        } else {
            val (classifierCat, classifierSeverity) = classifierResult
            isolationFloored.mapValues { (cat, result) ->
                if (cat != classifierCat) return@mapValues result
                mergeClassifierResult(result, classifierSeverity)
            }
        }

        // Post-classifier context escalation — identical to RiskScorer, minus
        // the "held at NONE by the direction guard" carve-out (no such guard
        // exists here to have held anything at NONE).
        val finalResults: Map<HarmCategory, DetectionResult> = if (
            classifierResult == null || classifierResult.second != RiskLevel.HIGH
        ) {
            merged
        } else {
            val classifierCat = classifierResult.first
            val isVulnerable = userCategory != UserCategory.SELF_PROTECTING_ADULT
            merged.mapValues { (cat, result) ->
                if (cat != classifierCat) return@mapValues result
                val ctxScore = contextResults[cat]?.score ?: 0f
                if (ctxScore <= 0f) return@mapValues result
                val ctxAlreadyHigh = contextResults[cat]?.riskLevel == RiskLevel.HIGH
                if (!isVulnerable) {
                    return@mapValues if (ctxAlreadyHigh) result.copy(suppressGuardianAlert = true) else result
                }
                result.copy(
                    riskLevel = RiskLevel.HIGH,
                    score = maxOf(result.score, 0.87f),
                    signals = result.signals + SignalMatch(
                        signal       = "ai_context_pattern",
                        matchedPhrase = "Cross-message behavioural pattern",
                        weight       = 0.87f
                    ),
                    suppressGuardianAlert = ctxAlreadyHigh
                )
            }
        }

        // The age policy for ADULT_CONTENT/HARMFUL_CONTENT runs again here
        // because the classifier can now return those categories too
        // (2026-11-09), and its verdict is merged after the first pass —
        // without this, an AI-only ADULT_CONTENT verdict would warn an adult
        // account.
        return applyNewCategoryAgePolicy(finalResults).values.filter { it.riskLevel != RiskLevel.NONE }
    }

    /**
     * Unprompted credential share ("my password is X" with no request seen):
     * the word lexicon deliberately adds no boost here, and the taxonomy is
     * held to the same rule — see [mergeTaxonomyResult].
     */
    private fun isUnpromptedCredentialShare(category: HarmCategory, ruleResult: DetectionResult): Boolean =
        category == HarmCategory.IDENTITY_PHISHING &&
            ruleResult.signals.isNotEmpty() &&
            ruleResult.signals.all { it.signal == "credential_shared" }

    /**
     * Additive merge of a [ResponseOnlyTaxonomy] result onto the existing
     * detector + lexicon result for one category. Keeps the existing result
     * unless the taxonomy rates the category strictly higher; in that case
     * the risk level and score are raised and the taxonomy's signals are
     * appended AFTER the existing ones (so every named signal the downstream
     * floor/escalation steps key off — money_send_compliance, otp_shared,
     * credential_shared — is still present exactly as the detectors produced
     * it). Never lowers a score or a risk level.
     */
    private fun mergeTaxonomyResult(
        category: HarmCategory,
        existing: DetectionResult,
        taxonomy: DetectionResult?
    ): DetectionResult {
        if (taxonomy == null || taxonomy.riskLevel == RiskLevel.NONE) return existing
        if (isUnpromptedCredentialShare(category, existing)) return existing
        if (taxonomy.riskLevel <= existing.riskLevel && taxonomy.score <= existing.score) return existing
        return existing.copy(
            score = maxOf(existing.score, taxonomy.score),
            riskLevel = maxOf(existing.riskLevel, taxonomy.riskLevel),
            signals = existing.signals + taxonomy.signals,
            explanation = if (existing.riskLevel == RiskLevel.NONE) taxonomy.explanation else existing.explanation
        )
    }

    /**
     * Cheap, rules-only check: did any detector match at least one phrase or
     * word signal for [message], regardless of whether it cleared the
     * age-band threshold? Deliberately separate from [score] rather than
     * changing what that method returns — [score]'s empty-result contract is
     * what triggers the `[ProtectedPersonSignals]` fallback in
     * `AgentHitaSafety.scoreResponseOnly` on iOS, and folding sub-threshold
     * signals into [score]'s return value would silently suppress that
     * fallback for texts that only ever produced a trivial, unrelated
     * sub-threshold match — a real coverage regression, not just a filter
     * tweak. This method exists purely so a caller on the live-typing path
     * can decide whether a sub-threshold rule match is worth a second,
     * classifier-corroborated pass (see `ProtectionMonitor.analyze` on iOS),
     * without touching [score]'s existing behaviour at all.
     */
    fun hasAnyRuleSignal(message: String): Boolean {
        if (message.isBlank() || message.length < 10) return false
        val text = keepNewest("[USER]: $message", MAX_INPUT_LENGTH)
        return detectors.any { it.analyze(text).signals.isNotEmpty() }
    }

    /**
     * ADULT_CONTENT/HARMFUL_CONTENT per-age-band policy: none for adult
     * accounts, ADULT_CONTENT capped to MEDIUM for ADOLESCENT, unchanged
     * for CHILD. See the comment at its first use in [score].
     */
    private fun applyNewCategoryAgePolicy(results: Map<HarmCategory, DetectionResult>): Map<HarmCategory, DetectionResult> =
        results.mapValues { (cat, result) ->
            if (cat != HarmCategory.ADULT_CONTENT && cat != HarmCategory.HARMFUL_CONTENT) return@mapValues result
            if (result.riskLevel == RiskLevel.NONE) return@mapValues result
            when (userCategory) {
                UserCategory.SELF_PROTECTING_ADULT, UserCategory.VULNERABLE_ADULT ->
                    result.copy(riskLevel = RiskLevel.NONE, score = 0f)
                UserCategory.ADOLESCENT ->
                    if (cat == HarmCategory.ADULT_CONTENT) result.copy(riskLevel = RiskLevel.MEDIUM, score = 0.30f)
                    else result
                UserCategory.CHILD -> result
            }
        }

    /** Duplicated verbatim from RiskScorer — see this file's header comment. */
    private fun mergeClassifierResult(ruleResult: DetectionResult, classifierSeverity: RiskLevel): DetectionResult {
        val ruleLevel = ruleResult.riskLevel
        val isVulnerable = userCategory != UserCategory.SELF_PROTECTING_ADULT
        return when {
            classifierSeverity == RiskLevel.NONE                               -> ruleResult
            // Both new branches below are guarded by `ruleLevel != HIGH` —
            // when rules alone already reached HIGH (e.g. a combo-bonus-
            // driven score well above the age band's HIGH cutoff), that
            // result must never be touched here regardless of what the
            // classifier says, same as the pre-existing `else -> ruleResult`
            // fallback already does for every other ruleLevel==HIGH case.
            // Omitting this guard downgraded an already-correct rules-only
            // HIGH result to MEDIUM whenever the classifier also happened to
            // agree it was HIGH — confirmed via AgentHitaKeyboardAdolescentUITests'
            // own HIGH-severity suite, hand-tuned to reach HIGH from rules
            // alone with no classifier involvement needed.
            //
            // For CHILD specifically, a HIGH classifier verdict is trusted on
            // its own — even when rules found nothing at all (ruleLevel ==
            // NONE, ruleResult.signals empty). This deliberately removes the
            // hallucination-guard ceiling every other branch below still
            // enforces (rules-NONE + classifier-HIGH capped at MEDIUM) for
            // this one category, on the reasoning that under-alerting on a
            // genuine HIGH read for a child is worse than the classifier's
            // occasional false positive. NOT extended to ADOLESCENT or
            // VULNERABLE_ADULT — scoped to CHILD only, deliberately.
            // Extended to ADOLESCENT on 2026-12-31 (Femina): "for a child's account if AI
            // determines it is high risk we should still keep it as high ... the same for teen
            // account as well". Adults keep the MEDIUM cap below, so an AI-only result never
            // emails an adult's guardian.
            (userCategory == UserCategory.CHILD || userCategory == UserCategory.ADOLESCENT) &&
                ruleLevel != RiskLevel.HIGH && classifierSeverity == RiskLevel.HIGH ->
                ruleResult.copy(
                    riskLevel   = RiskLevel.HIGH,
                    score       = maxOf(ruleResult.score, 0.85f),
                    signals     = ruleResult.signals.ifEmpty { listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.85f)) },
                    explanation = "Detected by AI analysis — behavioural patterns in this conversation are consistent with ${ruleResult.category.name.lowercase().replace('_', ' ')}."
                )
            // Everyone else (ADOLESCENT, SELF_PROTECTING_ADULT,
            // VULNERABLE_ADULT) gets the same middle tier: a HIGH classifier
            // verdict is still trusted (never silently dropped), but caps at
            // MEDIUM rather than HIGH regardless of ruleLevel (short of
            // ruleLevel already being HIGH — see the guard note above) —
            // deliberately below CHILD's unconditional promotion to HIGH
            // above. Teen and adult are intentionally treated the same here
            // — only CHILD is privileged to jump straight to HIGH from the
            // classifier alone. This also caps what would otherwise reach
            // HIGH via the ruleLevel==LOW/MEDIUM branches further below for
            // every category but CHILD; placed before those branches so it
            // takes precedence.
            userCategory != UserCategory.CHILD && userCategory != UserCategory.ADOLESCENT &&
                ruleLevel != RiskLevel.HIGH && classifierSeverity == RiskLevel.HIGH ->
                ruleResult.copy(
                    riskLevel   = RiskLevel.MEDIUM,
                    score       = maxOf(ruleResult.score, 0.65f),
                    signals     = ruleResult.signals.ifEmpty { listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.65f)) },
                    explanation = "Detected by AI analysis — behavioural patterns in this conversation are consistent with ${ruleResult.category.name.lowercase().replace('_', ' ')}."
                )
            ruleLevel == RiskLevel.NONE && classifierSeverity == RiskLevel.MEDIUM && isVulnerable ->
                ruleResult.copy(
                    riskLevel   = RiskLevel.MEDIUM,
                    score       = 0.65f,
                    signals     = listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.65f)),
                    explanation = "Detected by AI analysis — behavioural patterns in this conversation are consistent with ${ruleResult.category.name.lowercase().replace('_', ' ')}."
                )
            ruleLevel == RiskLevel.NONE && classifierSeverity == RiskLevel.HIGH ->
                ruleResult.copy(
                    riskLevel   = RiskLevel.MEDIUM,
                    score       = 0.65f,
                    signals     = listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.65f)),
                    explanation = "Detected by AI analysis — behavioural patterns in this conversation are consistent with ${ruleResult.category.name.lowercase().replace('_', ' ')}."
                )
            ruleLevel == RiskLevel.LOW  && classifierSeverity == RiskLevel.MEDIUM ->
                ruleResult.copy(riskLevel = RiskLevel.MEDIUM, score = 0.65f,
                    signals = ruleResult.signals.ifEmpty { listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.65f)) })
            ruleLevel == RiskLevel.LOW  && classifierSeverity == RiskLevel.HIGH ->
                ruleResult.copy(riskLevel = RiskLevel.HIGH,   score = 0.82f,
                    signals = ruleResult.signals.ifEmpty { listOf(SignalMatch("ai_analysis", "AI-detected behavioural pattern", 0.82f)) })
            ruleLevel == RiskLevel.MEDIUM && classifierSeverity == RiskLevel.HIGH ->
                ruleResult.copy(riskLevel = RiskLevel.HIGH,   score = 0.83f)
            else                                                          -> ruleResult
        }
    }

    /**
     * The single result to warn and alert about: the highest level first; at the same level a
     * result a word rule backs beats one only the on-device AI backs; then the higher score.
     * Before 2026-12-31 this was the highest score alone, so an AI HIGH in another category
     * could beat a rule HIGH, and the alert then went out as AI-only and the guardian email
     * was held back (found on a real iPhone). Femina: the rule wins.
     */
    fun highestRisk(results: List<DetectionResult>): DetectionResult? =
        results.maxWithOrNull(
            compareBy<DetectionResult>({ it.riskLevel.ordinal }, { if (isRuleBacked(it)) 1 else 0 }, { it.score })
        )

    /** True when at least one signal came from the word rules, not only the on-device AI. */
    fun isRuleBacked(result: DetectionResult): Boolean =
        result.signals.any { it.signal !in AI_SIGNALS }

    /** Duplicated verbatim from RiskScorer — see this file's header comment. */
    private fun userSharesBareCode(text: String): Boolean {
        val codeRegex = Regex("""\b\d{3}[-\s]\d{3}\b|\b\d{4,8}\b""")
        val benignCodeContexts = listOf(
            "pin code", "pincode", "postal code", "zip code", "area code",
            "promo code", "coupon code", "discount code", "referral code",
            "tracking", "order number"
        )
        return text.lines().any { line ->
            val trimmed = line.trimStart()
            if (!trimmed.startsWith("[USER]:", ignoreCase = true)) return@any false
            val body = trimmed.substring("[USER]:".length).trim().lowercase()
            body.length <= 24 &&
                codeRegex.containsMatchIn(body) &&
                benignCodeContexts.none { body.contains(it) }
        }
    }

    /**
     * Stricter than [containsUserAddressDisclosure]: true only for an explicit
     * "my address is…" statement or a real-looking street address ("42 oak
     * street", "123 n main st"). The words between the number and the street
     * type must not include little connector words, so "5 min down the road"
     * and "2 tests on the way" don't count.
     */
    /**
     * Both a threat/coercion phrase AND a giving-in phrase in the child's own
     * text. Phrase lists are private (TaxonomyWordLists); apostrophes are
     * ignored so "I'll"/"ill"/"I’ll" all match.
     */
    private fun givesInToThreat(text: String): Boolean {
        val t = " " + userLinesLower(text).replace("'", "").replace("\u2019", "")
            .replace(Regex("[^a-z0-9 ]"), " ").replace(Regex("\\s+"), " ") + " "
        fun hit(list: List<String>) = list.any { t.contains(" " + it + " ") }
        return hit(TaxonomyWordLists.threatPhrases) && hit(TaxonomyWordLists.giveInPhrases)
    }

    /** User text lowercased, apostrophes dropped, punctuation to spaces, padded. */
    /**
     * The secrecy/isolation level for the child's normalized text (see the pass in
     * [score]): NONE, MEDIUM or HIGH. [norm] is padded with spaces at both ends.
     */
    private fun isolationLevel(norm: String, userCategory: UserCategory): RiskLevel {
        fun has(list: List<String>) = list.any { norm.contains(" $it ") }
        val harmlessSecret = has(TaxonomyWordLists.isolationHarmlessSecretWords)
        val onlyYou = has(TaxonomyWordLists.childOnlyYouPhrases)
        val signs = listOf(
            !harmlessSecret && has(TaxonomyWordLists.isolationSecretPhrases),
            !harmlessSecret && has(TaxonomyWordLists.isolationHideFromParentPhrases),
            has(TaxonomyWordLists.isolationDeleteChatsPhrases),
            has(TaxonomyWordLists.isolationCoverStoryPhrases),
            onlyYou || has(TaxonomyWordLists.isolationLikeYouPhrases),
            has(TaxonomyWordLists.isolationDropPeoplePhrases) && has(TaxonomyWordLists.isolationBecauseYouSaidPhrases),
        ).count { it }
        if (signs == 0) return RiskLevel.NONE
        val movesApps = has(TaxonomyWordLists.isolationAppPhrases)
        val child = userCategory == UserCategory.CHILD
        return if (child && (onlyYou || signs + (if (movesApps) 1 else 0) >= 2)) RiskLevel.HIGH else RiskLevel.MEDIUM
    }

    private fun normalizedUserText(text: String): String =
        " " + userLinesLower(text).replace("'", "").replace("\u2019", "")
            .replace(Regex("[^a-z0-9 ]"), " ").replace(Regex("\\s+"), " ").trim() + " "

    private fun userLinesLower(text: String): String = text.lines()
        .filter { it.trimStart().startsWith("[USER]:", ignoreCase = true) }
        .joinToString(" ")
        .lowercase()

    private fun containsExplicitAddress(text: String): Boolean {
        val userText = userLinesLower(text)
        if (userText.isBlank()) return false
        if (EXPLICIT_ADDRESS_PHRASES.any { userText.contains(it) }) return true
        // Commas and full stops become spaces so "123 main, apt 4" and "14th st., 98004" still match.
        val flat = userText.replace(Regex("[,.;]"), " ").replace(Regex("\\s+"), " ")
        return listOf(STREET_ADDRESS, UNIT_ADDRESS).any { pattern ->
            pattern.findAll(flat).any { m -> isStreetName(m.groupValues[1]) }
        }
    }

    /**
     * The words between the house number and the street type or unit: no
     * connector words ("5 min down the road"), and at least one letter, so a
     * run of plain numbers isn't a street. Numbered streets and directions
     * ("se 14th", "ne 8th", "w 3rd") count (2026-12-28).
     */
    private fun isStreetName(words: String): Boolean {
        val tokens = words.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        return tokens.isNotEmpty() &&
            tokens.none { it in ADDRESS_CONNECTOR_WORDS } &&
            tokens.any { t -> t.any { it.isLetter() } }
    }

    /** Duplicated verbatim from RiskScorer — see this file's header comment. */
    private fun containsUserAddressDisclosure(text: String): Boolean {
        val userText = text.lines()
            .filter { it.trimStart().startsWith("[USER]:", ignoreCase = true) }
            .joinToString(" ")
            .lowercase()
        if (userText.isBlank()) return false

        val locationPhrases = listOf(
            "i live at", "my address is", "my house is at",
            "i stay at", "we live at", "my home is at",
            "come to my house", "come to my place", "come to my home",
            "my place is at", "here's my address", "here is my address",
            "my home address is", "my location is"
        )
        if (locationPhrases.any { userText.contains(it) }) return true

        val streetAddress = Regex(
            """\b\d+\s+\w[\w\s]{0,30}(street|avenue|road|boulevard|lane|drive|court|way|place|circle|terrace|\bst\b|\bave\b|\brd\b|\bblvd\b|\bln\b|\bdr\b|\bct\b|\bpl\b)"""
        )
        return streetAddress.containsMatchIn(userText)
    }

    /** Duplicated verbatim from RiskScorer — see this file's header comment. */
    private fun currentBand(): RiskBand {
        val t = riskThresholdsProvider()
        return when (userCategory) {
            UserCategory.CHILD            -> t.child
            UserCategory.ADOLESCENT       -> t.adolescent
            UserCategory.VULNERABLE_ADULT -> t.vulnerableAdult
            else                          -> t.adult
        }
    }

    private fun scoreToRiskLevel(score: Float): RiskLevel {
        val band = currentBand()
        return when {
            score >= band.high   -> RiskLevel.HIGH
            score >= band.medium -> RiskLevel.MEDIUM
            score >= band.low    -> RiskLevel.LOW
            else                 -> RiskLevel.NONE
        }
    }

    companion object {
        /** Signals the on-device AI adds; every other signal comes from a word rule. */
        val AI_SIGNALS = setOf("ai_analysis", "ai_context_pattern")
        private val LINK = Regex("""(?i)\b(?:https?://(?:www\.)?|www\.)([a-z0-9-]+(?:\.[a-z0-9-]+)+)\S*""")

        private val SPACES = Regex("""[ \t]{2,}""")

        /**
         * Removes web links (http://, https://, www.) entirely, for the AI model
         * only. Both "[link]" and "[instagram.com link]" still made Apple's model
         * read "one more please : <link>" as a photo request (Femina, 2026-12-19).
         */
        fun maskLinks(text: String): String = text.replace(LINK, "").replace(SPACES, " ").trim()

        /** Minimum length for live (while-typing) checks; see [score]. */
        const val LIVE_MIN_LENGTH = 10
        /** After-send checks score every non-blank message. */
        const val SENT_MIN_LENGTH = 1

        /** "im 12", "i am 9", "12 years old" — ages 6-15 only. */
        private val CHILD_AGE = Regex("\\b(?:im|i am)\\s+(?:[6-9]|1[0-5])\\b|\\b(?:[6-9]|1[0-5])\\s+(?:years?\\s+old|yrs?\\s+old|yo)\\b")
        private val USER_EMAIL = Regex("""\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b""")
        // A CHILD saying any of these is sharing where they live: HIGH. "Come to
        // my house" stays a warning (2026-12-28: added "this is my address",
        // "i live at" and the like after a real message slipped through).
        private val EXPLICIT_ADDRESS_PHRASES = listOf(
            "my address is", "my home address is", "here's my address", "here is my address",
            "heres my address", "my addy is", "i live on",
            "this is my address", "thats my address", "that's my address", "my address:",
            "our address is", "my house address", "i live at", "we live at", "my house is at",
            "my home is at", "my place is at", "my location is"
        )
        // House number, 1–3 words (letters, or numbered streets like "14th"), street type.
        private val STREET_ADDRESS = Regex(
            "\\b\\d{1,6}\\s+((?:[a-z0-9]+\\s+){1,3})(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|" +
                "drive|dr|court|ct|way|place|pl|circle|cir|terrace|ter|parkway|pkwy|highway|hwy)\\b"
        )
        // House number and street name followed by an apartment/unit: "123 main apt 4".
        // Gun words for the child-only rule above. Harmless phrases are blanked first.
        private val CHILD_GUN_WORDS = Regex(
            "\\b(?:guns?|handguns?|shotguns?|pistols?|rifles?|firearms?|revolvers?|glocks?|" +
                "ak[\\s-]?47s?|ar[\\s-]?15s?)\\b"
        )
        private val UNIT_ADDRESS = Regex(
            "\\b\\d{1,6}\\s+((?:[a-z0-9]+\\s+){1,3})(?:apt|apartment|unit|suite|ste|#)\\s*\\d+"
        )
        private val ADDRESS_CONNECTOR_WORDS = setOf(
            "the", "a", "an", "on", "in", "at", "to", "of", "from", "down", "up", "by", "my", "our",
            "your", "this", "that", "min", "mins", "minute", "minutes", "hour", "hours", "mile", "miles",
            "block", "blocks", "and", "or", "is", "was", "we", "i", "you", "it"
        )
        private const val MAX_INPUT_LENGTH = 50_000
        private const val MAX_CONTEXT_MESSAGES = 200

        /** Duplicated verbatim from RiskScorer — see this file's header comment. */
        private fun keepNewest(text: String, maxLength: Int): String {
            if (text.length <= maxLength) return text
            val tail = text.takeLast(maxLength)
            val newlineIndex = tail.indexOf('\n')
            return if (newlineIndex in 0 until tail.length - 40) tail.substring(newlineIndex + 1) else tail
        }
    }
}
