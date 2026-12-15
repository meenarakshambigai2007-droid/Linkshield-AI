package com.linkshield.ai.domain

/**
 * Extracts HTTP/HTTPS or bare domain URLs from incoming SMS/WhatsApp message text
 * without ever opening, resolving, or fetching them on the user's device.
 */
object UrlExtractor {
    private val urlRegex = Regex(
        pattern = """(?:https?://|www\.)[^\s<>"{}|\\^`\[\]]+|[a-zA-Z0-9-]{2,}\.(?:com|in|co\.in|org|net|xyz|tk|ml|ga|cf|gq|top|click|info|site|online|sbi|ly|me|io)(?:/[^\s<>"{}|\\^`\[\]]*)?""",
        options = setOf(RegexOption.IGNORE_CASE)
    )

    private val trailingPunctuation = charArrayOf('.', ',', '!', '?', ';', ':', ')', ']', '"', '\'')

    fun extractUrls(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        return urlRegex.findAll(text)
            .map { match -> match.value.trimEnd(*trailingPunctuation) }
            .filter { candidate -> candidate.length >= 4 && (!candidate.contains("@") || candidate.startsWith("http")) }
            .distinct()
            .toList()
    }

    /**
     * Strips query parameters and fragments before displaying or storing locally
     * so sensitive tokens are never persisted in scan history.
     */
    fun sanitizeForDisplay(rawUrl: String): String {
        val withoutQuery = rawUrl.substringBefore('?').substringBefore('#')
        return if (withoutQuery.length > 90) {
            withoutQuery.take(87) + "..."
        } else {
            withoutQuery
        }
    }
}
