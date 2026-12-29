package com.nuvio.tv.livetv.player

import android.net.Uri
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import androidx.media3.datasource.DefaultHttpDataSource
import androidx.media3.datasource.HttpDataSource
import androidx.media3.datasource.TransferListener
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import com.nuvio.stalker.StalkerMediaAuthorization
import com.nuvio.tv.core.vpn.protectHttpFactory
import com.nuvio.tv.livetv.data.ForgivingTls
import com.nuvio.tv.livetv.model.DrmInfo
import com.nuvio.tv.livetv.multiview.LiveTvMediaSourceBuilder
import com.nuvio.tv.livetv.stalker.StalkerMediaPolicy
import com.nuvio.vpn.android.VpnHttpClient
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.unmockkObject
import io.mockk.unmockkStatic
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.security.KeyStore
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Verifies ForgivingTls fallback across Live TV playback transports (LiveDns, LiveHttp,
 * LiveTvMediaSourceBuilder, PlaybackVpn, StalkerMediaPolicy) using the repo's synthetic
 * self-signed test certificate (SAN IP: 127.0.0.1, untrusted by the JVM trust store).
 */
@UnstableApi
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class LiveTvForgivingTlsTest {
    private lateinit var serverSsl: SSLContext

    @Before
    fun setUp() {
        val password = "changeit".toCharArray()
        val keys = KeyStore.getInstance("PKCS12").apply {
            requireNotNull(LiveTvForgivingTlsTest::class.java.getResourceAsStream("/subtitle-redirect-test.p12"))
                .use { load(it, password) }
        }
        val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(keys, password) }.keyManagers
        serverSsl = SSLContext.getInstance("TLS").apply { init(keyManagers, null, null) }
    }

    @After
    fun tearDown() {
        unmockkObject(LiveDns)
        unmockkStatic(VpnHttpClient::class)
        unmockkStatic("com.nuvio.tv.core.vpn.PlaybackVpnKt")
    }

    @Test
    fun `isTlsHandshakeFailure and shouldFallback classify certificate, DNS and hostname errors`() {
        val spec = DataSpec(Uri.parse("https://127.0.0.1/stream.ts"))
        val certPathFailure = HttpDataSource.HttpDataSourceException(
            SSLHandshakeException("Trust anchor not found").apply {
                initCause(CertPathValidatorException("Trust anchor for certification path not found"))
            },
            spec,
            HttpDataSource.HttpDataSourceException.TYPE_OPEN,
        )
        val certFailure = IOException(CertificateException("Expired certificate"))
        val dnsFailure = HttpDataSource.HttpDataSourceException(
            UnknownHostException("unresolved.invalid"),
            spec,
            HttpDataSource.HttpDataSourceException.TYPE_OPEN,
        )
        val hostnameMismatch = HttpDataSource.HttpDataSourceException(
            SSLPeerUnverifiedException("Hostname mismatch"),
            spec,
            HttpDataSource.HttpDataSourceException.TYPE_OPEN,
        )
        val timeout = HttpDataSource.HttpDataSourceException(
            SocketTimeoutException("timed out"),
            spec,
            HttpDataSource.HttpDataSourceException.TYPE_OPEN,
        )

        assertTrue(ForgivingTls.isTlsHandshakeFailure(certPathFailure))
        assertTrue(ForgivingTls.isTlsHandshakeFailure(certFailure))
        assertFalse(ForgivingTls.isTlsHandshakeFailure(dnsFailure))
        assertFalse(ForgivingTls.isTlsHandshakeFailure(hostnameMismatch))
        assertFalse(ForgivingTls.isTlsHandshakeFailure(timeout))
        assertFalse(ForgivingTls.isTlsHandshakeFailure(null))

        assertTrue(LiveDns.shouldFallback(certPathFailure))
        assertTrue(LiveDns.shouldFallback(certFailure))
        assertTrue(LiveDns.shouldFallback(dnsFailure))
        assertFalse(LiveDns.shouldFallback(hostnameMismatch))
        assertFalse(LiveDns.shouldFallback(timeout))
    }

    @Test
    fun `System DNS falls back to ForgivingTls on untrusted HTTPS and sticks for next segment`() {
        mockkObject(LiveDns)
        every { LiveDns.chosen() } returns false

        MockWebServer().use { secure ->
            secure.useHttps(serverSsl.socketFactory, false)
            secure.enqueue(MockResponse().setBody("segment-1"))
            secure.enqueue(MockResponse().setBody("segment-2"))

            val url1 = secure.url("/seg1.ts").newBuilder().host("127.0.0.1").build().toString()
            val url2 = secure.url("/seg2.ts").newBuilder().host("127.0.0.1").build().toString()
            val normalAttempts = AtomicInteger(0)
            val normalOnlyListener = object : TransferListener {
                override fun onTransferInitializing(source: DataSource, dataSpec: DataSpec, isNetwork: Boolean) {
                    normalAttempts.incrementAndGet()
                }
                override fun onTransferStart(source: DataSource, dataSpec: DataSpec, isNetwork: Boolean) = Unit
                override fun onBytesTransferred(source: DataSource, dataSpec: DataSpec, isNetwork: Boolean, bytesTransferred: Int) = Unit
                override fun onTransferEnd(source: DataSource, dataSpec: DataSpec, isNetwork: Boolean) = Unit
            }
            val normal = DefaultHttpDataSource.Factory()
                .setUserAgent("LiveTvTest/1.0")
                .setAllowCrossProtocolRedirects(true)
                .setTransferListener(normalOnlyListener)
            val source = LiveDns.httpFactory(normal, mapOf("X-Stream" to "test"), "LiveTvTest/1.0").createDataSource()

            assertEquals("segment-1", readAll(source, url1))
            assertEquals("First open must attempt normal once before falling back", 1, normalAttempts.get())

            assertEquals("segment-2", readAll(source, url2))
            assertEquals("Second open must stay on own without retrying normal", 1, normalAttempts.get())

            // Both successful requests reached the HTTPS server with headers intact.
            val req1 = secure.takeRequest(5, TimeUnit.SECONDS)!!
            val req2 = secure.takeRequest(5, TimeUnit.SECONDS)!!
            assertEquals("/seg1.ts", req1.path)
            assertEquals("LiveTvTest/1.0", req1.getHeader("User-Agent"))
            assertEquals("test", req1.getHeader("X-Stream"))
            assertEquals("/seg2.ts", req2.path)
        }
    }

    @Test
    fun `System DNS falls back to ForgivingTls after HTTP 302 redirect to untrusted HTTPS`() {
        mockkObject(LiveDns)
        every { LiveDns.chosen() } returns false

        MockWebServer().use { plain ->
            MockWebServer().use { secure ->
                secure.useHttps(serverSsl.socketFactory, false)
                val target = secure.url("/cdn/seg.ts").newBuilder().host("127.0.0.1").build()
                // First hit from DefaultHttpDataSource (fails TLS on target), second hit from OkHttp fallback.
                plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                secure.enqueue(MockResponse().setBody("redirected-ts-bytes"))

                val normal = DefaultHttpDataSource.Factory()
                    .setUserAgent("LiveTvTest/1.0")
                    .setAllowCrossProtocolRedirects(true)
                val source = LiveDns.httpFactory(normal, emptyMap(), "LiveTvTest/1.0").createDataSource()

                val (body, finalUri) = readAllWithUri(source, plain.url("/live/seg.ts").toString())
                assertEquals("redirected-ts-bytes", body)
                assertEquals(2, plain.requestCount)
                assertEquals(target.toString(), finalUri)
            }
        }
    }

    @Test
    fun `Custom DNS uses ForgivingTls directly for HTTPS and HTTP to HTTPS redirects`() {
        mockkObject(LiveDns)
        every { LiveDns.chosen() } returns true

        MockWebServer().use { plain ->
            MockWebServer().use { secure ->
                secure.useHttps(serverSsl.socketFactory, false)
                val target = secure.url("/cdn/seg.ts").newBuilder().host("127.0.0.1").build()
                plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                secure.enqueue(MockResponse().setBody("custom-dns-redirect"))
                secure.enqueue(MockResponse().setBody("custom-dns-direct"))

                val normal = DefaultHttpDataSource.Factory().setAllowCrossProtocolRedirects(true)
                val source = LiveDns.httpFactory(normal, emptyMap(), "LiveTvTest/1.0").createDataSource()

                assertEquals("custom-dns-redirect", readAll(source, plain.url("/live/seg.ts").toString()))
                assertEquals(1, plain.requestCount)
                assertEquals("custom-dns-direct", readAll(source, target.toString()))
            }
        }
    }

    @Test
    fun `hostname mismatch is still rejected under both System and Custom DNS`() {
        // Certificate SAN is IP:127.0.0.1 only, so connecting to 127.0.0.2 must fail hostname verification.
        val mismatchedAddress = InetAddress.getByName("127.0.0.2")
        for (customDns in listOf(false, true)) {
            mockkObject(LiveDns)
            every { LiveDns.chosen() } returns customDns
            try {
                MockWebServer().use { secure ->
                    secure.useHttps(serverSsl.socketFactory, false)
                    secure.start(mismatchedAddress, 0)
                    secure.enqueue(MockResponse().setBody("must-not-be-read"))
                    val mismatched = secure.url("/seg.ts").newBuilder().host("127.0.0.2").build().toString()
                    val normal = DefaultHttpDataSource.Factory().setAllowCrossProtocolRedirects(true)
                    val source = LiveDns.httpFactory(normal, emptyMap(), "LiveTvTest/1.0").createDataSource()

                    val thrown = assertThrows(HttpDataSource.HttpDataSourceException::class.java) {
                        readAll(source, mismatched)
                    }
                    assertTrue(
                        "Expected SSLPeerUnverifiedException for customDns=$customDns, got $thrown",
                        hasCause(thrown, SSLPeerUnverifiedException::class.java),
                    )
                }
            } finally {
                unmockkObject(LiveDns)
            }
        }
    }

    @Test
    fun `LiveHttp falls back to ForgivingTls on HTTP 302 redirect to untrusted HTTPS and rejects hostname mismatch`() {
        mockkStatic(VpnHttpClient::class)
        val fallbackCalls = AtomicInteger(0)
        every { VpnHttpClient.openConnection(any<URL>()) } answers {
            firstArg<URL>().openConnection() as HttpURLConnection
        }
        every { VpnHttpClient.openConnectionWith(any<URL>(), any<OkHttpClient>()) } answers {
            fallbackCalls.incrementAndGet()
            okHttpUrlConnection(firstArg(), secondArg())
        }

        // System DNS: HTTP -> 302 -> untrusted HTTPS falls back to LiveDns.client (ForgivingTls).
        mockkObject(LiveDns)
        every { LiveDns.chosen() } returns false
        MockWebServer().use { plain ->
            MockWebServer().use { secure ->
                secure.useHttps(serverSsl.socketFactory, false)
                val target = secure.url("/stream.ts").newBuilder().host("127.0.0.1").build()
                plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                secure.enqueue(MockResponse().setBody("timeshift-and-recording-ok"))

                val (body, finalUrl) = LiveHttp.fetch(plain.url("/channel.ts").toString(), emptyMap())
                assertEquals("timeshift-and-recording-ok", body)
                assertEquals(target.toString(), finalUrl)
                assertEquals(1, fallbackCalls.get())
                assertEquals(1, plain.requestCount)
            }
        }

        // Custom DNS: uses LiveDns.client (ForgivingTls) directly on the HTTPS redirect.
        every { LiveDns.chosen() } returns true
        MockWebServer().use { secure ->
            secure.useHttps(serverSsl.socketFactory, false)
            val target = secure.url("/custom.ts").newBuilder().host("127.0.0.1").build().toString()
            secure.enqueue(MockResponse().setBody("custom-dns-livehttp"))

            val (body, finalUrl) = LiveHttp.fetch(target, emptyMap())
            assertEquals("custom-dns-livehttp", body)
            assertEquals(target, finalUrl)
        }

        // Hostname mismatch must still fail via LiveHttp under both System and Custom DNS.
        for (customDns in listOf(false, true)) {
            every { LiveDns.chosen() } returns customDns
            MockWebServer().use { secure ->
                secure.useHttps(serverSsl.socketFactory, false)
                secure.start(InetAddress.getByName("127.0.0.2"), 0)
                secure.enqueue(MockResponse().setBody("must-not-be-read"))
                val mismatched = secure.url("/bad.ts").newBuilder().host("127.0.0.2").build().toString()
                assertThrows(
                    "Expected SSLPeerUnverifiedException for customDns=$customDns",
                    SSLPeerUnverifiedException::class.java,
                ) {
                    LiveHttp.fetch(mismatched, emptyMap())
                }
            }
        }
    }

    @Test
    fun `forgivingTls false rejects untrusted HTTPS under System DNS, Custom DNS and protectHttpFactory`() {
        for (customDns in listOf(false, true)) {
            mockkObject(LiveDns)
            every { LiveDns.chosen() } returns customDns
            try {
                MockWebServer().use { secure ->
                    secure.useHttps(serverSsl.socketFactory, false)
                    secure.enqueue(MockResponse().setBody("must-not-be-read"))
                    val url = secure.url("/license").newBuilder().host("127.0.0.1").build().toString()
                    val normal = DefaultHttpDataSource.Factory().setAllowCrossProtocolRedirects(true)
                    val source = LiveDns.httpFactory(normal, emptyMap(), "LiveTvTest/1.0", forgivingTls = false)
                        .createDataSource()

                    val thrown = assertThrows(HttpDataSource.HttpDataSourceException::class.java) {
                        readAll(source, url)
                    }
                    assertTrue(
                        "Expected SSLHandshakeException for customDns=$customDns, got $thrown",
                        hasCause(thrown, SSLHandshakeException::class.java),
                    )
                }
            } finally {
                unmockkObject(LiveDns)
            }
        }

        // Strict clients must never use ForgivingTls.socketFactory.
        assertNotEquals(ForgivingTls.socketFactory, LiveDns.strictClient.sslSocketFactory)
        val strictPlaybackMethod = Class.forName("com.nuvio.tv.core.vpn.PlaybackVpnKt")
            .getDeclaredMethod("getStrictPlaybackClient").apply { isAccessible = true }
        val strictVpnClient = strictPlaybackMethod.invoke(null) as OkHttpClient
        assertNotEquals(ForgivingTls.socketFactory, strictVpnClient.sslSocketFactory)

        // protectHttpFactory(..., forgivingTls = false) must wire strictPlaybackClient on the protected route.
        val routedFactory = protectHttpFactory(
            DefaultHttpDataSource.Factory(),
            emptyMap(),
            "LiveTvTest/1.0",
            forgivingTls = false,
        )
        val routedSource = routedFactory.createDataSource()
        val httpOnlySource = routedSource.javaClass.getDeclaredField("httpOnly")
            .apply { isAccessible = true }.get(routedSource)
        val callFactory = httpOnlySource.javaClass.getDeclaredField("callFactory")
            .apply { isAccessible = true }.get(httpOnlySource)
        val baseline = callFactory.javaClass.getDeclaredField("baseline")
            .apply { isAccessible = true }.get(callFactory) as OkHttpClient
        assertSame(strictVpnClient, baseline)
    }

    @Test
    fun `LiveTvMediaSourceBuilder DRM licenseHttp rejects untrusted HTTPS for both strictDrm true and false`() {
        mockkStatic("com.nuvio.tv.core.vpn.PlaybackVpnKt")
        every { protectHttpFactory(any(), any(), any(), any()) } answers { firstArg() }

        for (strictDrm in listOf(true, false)) {
            for (customDns in listOf(false, true)) {
                mockkObject(LiveDns)
                every { LiveDns.chosen() } returns customDns
                try {
                    MockWebServer().use { secure ->
                        secure.useHttps(serverSsl.socketFactory, false)
                        secure.enqueue(MockResponse().setBody("license-must-not-be-read"))
                        val licenseUrl = secure.url("/license").newBuilder().host("127.0.0.1").build().toString()
                        val mediaUrl = secure.url("/stream.ts").newBuilder().host("127.0.0.1").build().toString()

                        val source = LiveTvMediaSourceBuilder(
                            drm = DrmInfo(scheme = "widevine", license = licenseUrl),
                            strictDrm = strictDrm,
                        ).build(mediaUrl, mapOf("User-Agent" to "LiveTvDrm/1.0"), isLive = true) as ProgressiveMediaSource

                        val drmManager = ProgressiveMediaSource::class.java.getDeclaredField("drmSessionManager")
                            .apply { isAccessible = true }.get(source)
                        val callback = drmManager.javaClass.getDeclaredField("callback")
                            .apply { isAccessible = true }.get(drmManager)
                        val licenseFactory = callback.javaClass.getDeclaredField("dataSourceFactory")
                            .apply { isAccessible = true }.get(callback) as HttpDataSource.Factory

                        val thrown = assertThrows(HttpDataSource.HttpDataSourceException::class.java) {
                            readAll(licenseFactory.createDataSource(), licenseUrl)
                        }
                        assertTrue(
                            "DRM license must reject untrusted TLS (strictDrm=$strictDrm, customDns=$customDns), got $thrown",
                            hasCause(thrown, SSLHandshakeException::class.java),
                        )
                    }
                } finally {
                    unmockkObject(LiveDns)
                }
            }
        }
    }

    @Test
    fun `LiveTvMediaSourceBuilder plays HTTP 302 redirect to untrusted HTTPS under both DNS modes`() {
        mockkStatic("com.nuvio.tv.core.vpn.PlaybackVpnKt")
        every { protectHttpFactory(any(), any(), any()) } answers { firstArg() }

        for (customDns in listOf(false, true)) {
            mockkObject(LiveDns)
            every { LiveDns.chosen() } returns customDns
            try {
                MockWebServer().use { plain ->
                    MockWebServer().use { secure ->
                        secure.useHttps(serverSsl.socketFactory, false)
                        val target = secure.url("/media/live.ts").newBuilder().host("127.0.0.1").build()
                        plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                        if (!customDns) {
                            plain.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target.toString()))
                        }
                        secure.enqueue(MockResponse().setHeader("Content-Type", "video/mp2t").setBody("ts-payload"))

                        val source = LiveTvMediaSourceBuilder().build(
                            plain.url("/channel.ts").toString(),
                            mapOf("User-Agent" to "LiveTvBuilder/1.0"),
                            isLive = true,
                        ) as ProgressiveMediaSource
                        val factory = ProgressiveMediaSource::class.java.getDeclaredField("dataSourceFactory")
                            .apply { isAccessible = true }.get(source) as DataSource.Factory
                        val dataSource = factory.createDataSource()
                        assertEquals("ts-payload", readAll(dataSource, source.mediaItem.localConfiguration!!.uri.toString()))
                    }
                }
            } finally {
                unmockkObject(LiveDns)
            }
        }
    }

    @Test
    fun `LiveDns, PlaybackVpn and StalkerMediaPolicy clients apply ForgivingTls and keep hostname verification`() {
        val defaultVerifier = OkHttpClient().hostnameVerifier

        assertSame(ForgivingTls.socketFactory, LiveDns.client.sslSocketFactory)
        assertEquals(defaultVerifier, LiveDns.client.hostnameVerifier)

        val playbackClientMethod = Class.forName("com.nuvio.tv.core.vpn.PlaybackVpnKt")
            .getDeclaredMethod("getPlaybackClient").apply { isAccessible = true }
        val vpnClient = playbackClientMethod.invoke(null) as OkHttpClient
        assertSame(ForgivingTls.socketFactory, vpnClient.sslSocketFactory)
        assertEquals(defaultVerifier, vpnClient.hostnameVerifier)

        val policy = StalkerMediaPolicy(
            StalkerMediaAuthorization("https://127.0.0.1/portal.php", emptyMap()),
            requireHttps = true,
        ) { }
        try {
            policy.httpFactory()
            val stalkerClient = StalkerMediaPolicy::class.java.getDeclaredField("client")
                .apply { isAccessible = true }.get(policy) as OkHttpClient
            assertSame(ForgivingTls.socketFactory, stalkerClient.sslSocketFactory)
            assertEquals(defaultVerifier, stalkerClient.hostnameVerifier)
            assertNotEquals(OkHttpClient().sslSocketFactory, stalkerClient.sslSocketFactory)
        } finally {
            policy.retire()
        }
    }

    private fun readAll(source: DataSource, url: String): String = readAllWithUri(source, url).first

    private fun readAllWithUri(source: DataSource, url: String): Pair<String, String?> {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(1024)
        var finalUri: String? = null
        try {
            source.open(DataSpec(Uri.parse(url)))
            finalUri = source.uri?.toString()
            while (true) {
                val n = source.read(buffer, 0, buffer.size)
                if (n < 0) break
                out.write(buffer, 0, n)
            }
            return out.toString(Charsets.UTF_8.name()) to finalUri
        } finally {
            runCatching { source.close() }
        }
    }

    private fun hasCause(error: Throwable, type: Class<out Throwable>): Boolean {
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth++ < 12) {
            if (type.isInstance(current)) return true
            current = current.cause
        }
        return false
    }

    private fun okHttpUrlConnection(address: URL, client: OkHttpClient): HttpURLConnection {
        return object : HttpURLConnection(address) {
            private var bodyBytes: ByteArray = ByteArray(0)
            private var statusCode = -1
            private var executed = false

            override fun connect() {
                if (executed) return
                val request = Request.Builder().url(url).apply {
                    requestProperties.forEach { (k, values) -> values.forEach { addHeader(k, it) } }
                }.build()
                val callClient = client.newBuilder()
                    .followRedirects(instanceFollowRedirects)
                    .followSslRedirects(instanceFollowRedirects)
                    .build()
                callClient.newCall(request).execute().use { resp ->
                    statusCode = resp.code
                    url = resp.request.url.toUrl()
                    bodyBytes = resp.body?.bytes() ?: ByteArray(0)
                }
                executed = true
            }

            override fun getResponseCode(): Int {
                connect()
                return statusCode
            }

            override fun getInputStream() = run {
                connect()
                bodyBytes.inputStream()
            }

            override fun disconnect() = Unit
            override fun usingProxy() = false
        }
    }
}
