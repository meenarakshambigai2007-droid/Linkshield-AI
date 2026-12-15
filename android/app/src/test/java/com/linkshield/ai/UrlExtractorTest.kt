package com.linkshield.ai

import com.linkshield.ai.domain.UrlExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlExtractorTest {
    @Test
    fun extractsUrlsFromSmsAndWhatsAppText() {
        val msg = "Your bank account will be blocked! Verify here: https://example-bank-verify.com/kyc?token=123."
        val urls = UrlExtractor.extractUrls(msg)
        assertEquals(listOf("https://example-bank-verify.com/kyc?token=123"), urls)
    }

    @Test
    fun extractsBareDomainsWithoutScheme() {
        val msg = "Pay courier fee at bit.ly/parcel-fee45 today!"
        val urls = UrlExtractor.extractUrls(msg)
        assertTrue(urls.contains("bit.ly/parcel-fee45"))
    }

    @Test
    fun sanitizeForDisplayStripsQueryAndTokens() {
        val cleaned = UrlExtractor.sanitizeForDisplay("https://evil.test/login?otp=9999&session=secret#frag")
        assertEquals("https://evil.test/login", cleaned)
    }
}
