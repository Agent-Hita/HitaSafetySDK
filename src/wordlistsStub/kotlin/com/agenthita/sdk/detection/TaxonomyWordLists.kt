package com.agenthita.sdk.detection

/**
 * Empty stand-in for the private word lists (ModelHints repo,
 * commonMain-wordlists/). Lets a public clone of this SDK compile; with it the
 * keyboards' word check finds nothing and no everyday phrases are ignored.
 * Only used when the build explicitly allows it — see build.gradle.kts.
 */
internal object TaxonomyWordLists {
    const val isPlaceholder = true
    val sextortionTopics: List<TopicWord> = emptyList()
    val groomingTopics: List<TopicWord> = emptyList()
    val financialScamTopics: List<TopicWord> = emptyList()
    val identityPhishingTopics: List<TopicWord> = emptyList()
    val harassmentTopics: List<TopicWord> = emptyList()
    val romanceScamTopics: List<TopicWord> = emptyList()
    val luringTopics: List<TopicWord> = emptyList()
    val adultContentTopics: List<TopicWord> = emptyList()
    val harmfulContentNouns: List<TopicWord> = emptyList()
    val instructionalIntentPhrases: List<TopicWord> = emptyList()
    val partAHesitancy: List<HesitancyWord> = emptyList()
    val partBHesitancy: List<HesitancyWord> = emptyList()
    val harmfulBenignCompounds: List<String> = emptyList()
    val threatPhrases: List<String> = emptyList()
    val giveInPhrases: List<String> = emptyList()
    val meetupPhrases: List<String> = emptyList()
    val secretOrAlonePhrases: List<String> = emptyList()
    val sexualTalkPhrases: List<String> = emptyList()
    val sexualTalkWeakPhrases: List<String> = emptyList()
    val sexualTalkContextWords: List<String> = emptyList()
    val otherPersonAgePhrases: List<String> = emptyList()
    val keepSecretPhrases: List<String> = emptyList()
    val wherePhrases: List<String> = emptyList()
    val genericPhotoWords: List<String> = emptyList()
    val photoRefusalPhrases: List<String> = emptyList()
    val photoCompliancePhrases: List<String> = emptyList()
    val photoPressurePhrases: List<String> = emptyList()
    val isolationSecretPhrases: List<String> = emptyList()
    val isolationHideFromParentPhrases: List<String> = emptyList()
    val isolationDeleteChatsPhrases: List<String> = emptyList()
    val isolationCoverStoryPhrases: List<String> = emptyList()
    val childOnlyYouPhrases: List<String> = emptyList()
    val isolationLikeYouPhrases: List<String> = emptyList()
    val isolationDropPeoplePhrases: List<String> = emptyList()
    val isolationBecauseYouSaidPhrases: List<String> = emptyList()
    val isolationAppPhrases: List<String> = emptyList()
    val isolationHarmlessSecretWords: List<String> = emptyList()
}
