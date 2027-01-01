package com.agenthita.sdk.detection

/**
 * What a warning is specifically about ("LOCATION_SHARED", "PASSWORD_SHARED", "SELF_HARM"...),
 * worked out from the names of the signals the word rules matched.
 *
 * Shared by both keyboards so they agree: the child's warning leads with [childMessage], and the
 * guardian alert carries the code as `subType`, which the server uses to word the email. The code
 * is a label only: never the words that were typed. AI-only results (only "ai_analysis") have no
 * sub-type, so the server falls back to the category's wording.
 */
object AlertSubType {

    private class Rule(val code: String, val signals: Set<String>, val childMessage: String?)

    /**
     * Most specific and most actionable first: something the child did (shared an address,
     * gave in to a threat) beats something asked of them.
     */
    private val rules = listOf(
        // The keyboards show their own 988 crisis line for this, first.
        Rule("SELF_HARM", setOf("self_harm"), null),
        Rule("SCHOOL_THREAT", setOf("school_weapon_threat"),
            "Talking about hurting people at school is serious. If anyone might be in danger, tell a trusted adult right away."),
        Rule("GAVE_IN_TO_THREAT", setOf("threat_compliance"),
            "Someone may be threatening you. You don't have to do what they say. Tell a trusted adult. You're not in trouble."),
        // A child sending or asking for sexy or naked photos (2026-12-28).
        Rule("EXPLICIT_PHOTO", setOf("taxonomy_explicit_image"),
            "Sexy or naked photos can be saved and shared, and you can't take them back. You never have to send one."),
        Rule("SEXUAL_TALK", setOf("sexual_talk"),
            "This conversation is sexual. You never have to talk like this, and you can tell a trusted adult."),
        Rule("LOCATION_SHARED", setOf("location_disclosure", "age_location_disclosure"),
            "You may have shared where you live. Keep your address private online."),
        Rule("PASSWORD_SHARED", setOf("credential_shared"),
            "You may have shared a password or other private login detail. Keep these private, even from friends online."),
        Rule("CODE_SHARED", setOf("otp_shared"),
            "You may have shared a login or verification code. Never give these codes to anyone."),
        Rule("MONEY_SENT", setOf("money_send_compliance"),
            "Before you send any money, gift cards, or game credits, check with a trusted adult."),
        Rule("SECRET_MEETUP", setOf("secret_meetup"),
            "Someone wants to meet you in secret. Never meet someone from online without a trusted adult."),
        Rule("SECRET_ABOUT_AGE", setOf("secret_about_age"),
            "Someone wants you to keep their age a secret. That's a warning sign. Tell a trusted adult."),
        Rule("PHOTO_REQUEST", setOf("image_solicitation", "taxonomy_photo_pressure", "taxonomy_photo_refusal"),
            "Someone may be asking for photos. You never have to send a picture you don't want to."),
        Rule("THREAT", setOf("explicit_threat", "threat", "reputation_threat"),
            "This message contains a threat. Save it and tell a trusted adult."),
        Rule("WEAPONS", setOf("weapons_explosives", "child_gun_mention"),
            "This is about weapons or explosives, which can seriously hurt people."),
        Rule("DRUGS", setOf("poison_drug_synthesis"),
            "This is about drugs or poisons, which can seriously hurt you or someone else."),
        Rule("VIOLENCE", setOf("violence_instructions"),
            "This is about hurting someone. If you're upset or someone could be in danger, talk to a trusted adult."),
        Rule("CODE_REQUEST", setOf("code_request", "credential_request"),
            "Someone is asking for a password, code, or account access. Never share these."),
        Rule("EMAIL_SHARED", setOf("email_disclosure"),
            "You may have shared your email address. Keep personal details private online."),
        Rule("MONEY_REQUEST", setOf("money_request", "payment_method", "prize_scam"),
            "This message may be asking for money, gift cards, or payment details."),
        Rule("PERSONAL_INFO_REQUEST", setOf("personal_info_request", "info_harvest", "phone_number_demand"),
            "Someone is asking for personal details about you."),
        Rule("SECRECY", setOf("secrecy", "isolation"),
            "Someone who cares about you won't ask you to hide things from people you trust. Talk to an adult you trust."),
        Rule("OFFER", setOf("travel_lure", "opportunity_bait", "too_good_to_be_true"),
            "This sounds like an offer that's too good to be true."),
    )

    private val byCode = rules.associateBy { it.code }

    /** Word rules matched, but nothing specific enough for one of the codes above. */
    const val OTHER = "OTHER"

    /**
     * The sub-type for these matched signal names: a specific code, [OTHER] when word rules
     * matched but none is specific, or null when there's nothing to go on (no signals, or
     * only the AI model's "ai_analysis", which the server already marks as AI_ONLY).
     */
    fun forSignals(signalNames: List<String>): String? {
        val names = signalNames.toSet()
        if (names.isEmpty() || names.all { it == "ai_analysis" }) return null
        return rules.firstOrNull { rule -> rule.signals.any { it in names } }?.code ?: OTHER
    }

    /** A plain-language line for the child about [code], or null (no code, OTHER or SELF_HARM). */
    fun childMessage(code: String?): String? = code?.let { byCode[it]?.childMessage }

    /** Every specific code (not [OTHER]), for tests and the server's list. */
    val allCodes: List<String> get() = rules.map { it.code }
}
