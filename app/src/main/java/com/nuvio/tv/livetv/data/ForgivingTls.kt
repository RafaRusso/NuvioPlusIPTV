package com.nuvio.tv.livetv.data

import android.util.Log
import okhttp3.OkHttpClient
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Connections to your own Live TV playlists, guides and streams, the way other IPTV players do
 * them: a server whose certificate this TV can't check ("Chain validation failed": older boxes
 * don't know newer certificate authorities, or the provider's certificate is out of date or
 * self-made) still works.
 * The TV's own check runs first; only when it fails is the connection let through, with a line in
 * the Start-Up Report. The server's name is still checked as usual. Only for the addresses you
 * typed in yourself: nothing of Nuvio's own uses this.
 */
internal object ForgivingTls {
    private const val TAG = "ForgivingTls"
    private val reported = java.util.Collections.synchronizedSet(HashSet<String>())

    private val system: X509TrustManager? = runCatching {
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(null as KeyStore?) }
            .trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
    }.getOrNull()

    val trustManager: X509TrustManager? = system?.let { sys ->
        object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                sys.checkClientTrusted(chain, authType)

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                try {
                    sys.checkServerTrusted(chain, authType)
                } catch (e: CertificateException) {
                    val who = chain?.firstOrNull()?.subjectX500Principal?.name.orEmpty()
                    runCatching { Log.w(TAG, "Certificate not trusted by this TV, allowed for Live TV: $who", e) }
                    // Once per server, not on every connection.
                    if (reported.add(who)) runCatching {
                        com.nuvio.tv.livetv.model.LiveTvLoadReport.add(
                            "A Live TV server's certificate couldn't be checked on this TV (${e.message ?: "chain validation failed"}); allowed anyway: $who"
                        )
                    }
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = sys.acceptedIssuers
        }
    }

    val socketFactory: SSLSocketFactory? = trustManager?.let { tm ->
        runCatching {
            SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(tm), SecureRandom()) }.socketFactory
        }.getOrNull()
    }

    private val defaultHostnameVerifier: HostnameVerifier by lazy { OkHttpClient().hostnameVerifier }

    /**
     * Hostname verifier for Live TV media streams: runs OkHttp's normal verifier first and only
     * allows a name mismatch (for example a provider's XUI.one server presenting a generic cert on
     * a literal IP address) after logging it once per host and certificate subject.
     */
    val hostnameVerifier: HostnameVerifier = HostnameVerifier { hostname, session ->
        if (defaultHostnameVerifier.verify(hostname, session)) return@HostnameVerifier true
        val who = runCatching {
            (session.peerCertificates.firstOrNull() as? X509Certificate)?.subjectX500Principal?.name
        }.getOrNull().orEmpty()
        runCatching { Log.w(TAG, "Certificate name mismatch for Live TV stream ($hostname vs $who), allowed anyway") }
        // Once per host + server cert subject, not on every segment.
        if (reported.add("host:$hostname:$who")) runCatching {
            com.nuvio.tv.livetv.model.LiveTvLoadReport.add(
                "A Live TV stream server's certificate name didn't match ($hostname); allowed anyway: $who"
            )
        }
        true
    }

    /**
     * Configures [builder] with [socketFactory] and [trustManager] when available.
     * Hostname verification stays strict by default; pass [allowHostnameMismatch] = `true` only
     * for Live TV media stream clients (never for DRM licenses, playlists, add-ons or Nuvio APIs).
     */
    fun applyTo(
        builder: OkHttpClient.Builder,
        allowHostnameMismatch: Boolean = false,
    ): OkHttpClient.Builder {
        val tm = trustManager
        val sf = socketFactory
        if (tm != null && sf != null) builder.sslSocketFactory(sf, tm)
        if (allowHostnameMismatch) builder.hostnameVerifier(hostnameVerifier)
        return builder
    }

    /**
     * True when [error] looks like a TLS handshake or certificate trust failure (for example an
     * older TV rejecting a newer CA chain). Hostname mismatches ([SSLPeerUnverifiedException])
     * are only included when [allowHostnameMismatch] is `true`.
     */
    fun isTlsHandshakeFailure(
        error: Throwable?,
        allowHostnameMismatch: Boolean = false,
    ): Boolean {
        var e = error
        var depth = 0
        while (e != null && depth++ < 8) {
            if (e is SSLHandshakeException || e is CertificateException || e is CertPathValidatorException) return true
            if (allowHostnameMismatch && e is SSLPeerUnverifiedException) return true
            e = e.cause
        }
        return false
    }
}
