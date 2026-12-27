package com.domainsofshame.android.patcher

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * Pure-Kotlin zero-dependency APK ZipAligner & Dual Signer (JAR Signature v1 + APK Signature Scheme v2).
 * Produces APKs that pass Android SDK `apksigner verify --min-sdk-version 26` and install cleanly on Android 8-16.
 */
object ApkSigner {

    data class SigningIdentity(
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
        val certDer: ByteArray
    )

    data class ZipEntryPayload(
        val name: String,
        val data: ByteArray,
        val stored: Boolean // true = STORED (uncompressed), false = DEFLATED
    )

    private const val APK_SIG_BLOCK_MAGIC_LO = 0x20676953204b5041L // "APK Sig "
    private const val APK_SIG_BLOCK_MAGIC_HI = 0x3234206b636f6c42L // "Block 42"
    private const val APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871a
    private const val SIG_ALG_RSA_PKCS1_V1_5_WITH_SHA256 = 0x0103
    private const val CHUNK_SIZE_BYTES = 1024 * 1024 // 1 MiB per APK v2 spec

    /**
     * Loads or generates a persistent RSA-2048 self-signed signing identity in [keyDir].
     */
    fun loadOrCreateIdentity(keyDir: File): SigningIdentity {
        keyDir.mkdirs()
        val keyFile = File(keyDir, "dospatch_rsa2048.pk8")
        val certFile = File(keyDir, "dospatch_rsa2048.der")

        if (keyFile.exists() && certFile.exists()) {
            try {
                val keyBytes = keyFile.readBytes()
                val certBytes = certFile.readBytes()
                val priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(keyBytes))
                val cf = CertificateFactory.getInstance("X.509")
                val cert = cf.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate
                return SigningIdentity(priv, cert, certBytes)
            } catch (_: Exception) {
                // Regenerate below if corrupted
            }
        }

        val identity = generateSelfSignedIdentity()
        keyFile.writeBytes(identity.privateKey.encoded)
        certFile.writeBytes(identity.certDer)
        return identity
    }

    fun generateSelfSignedIdentity(): SigningIdentity {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val kp: KeyPair = kpg.generateKeyPair()

        val certDer = buildSelfSignedX509V3Cert(kp)
        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
        return SigningIdentity(kp.private, cert, certDer)
    }

    /**
     * Writes an aligned APK containing [entries] with JAR v1 signature entries AND
     * an APK Signature Scheme v2 Signing Block, then writes to [outputApk].
     */
    fun buildAlignedAndSignedApk(
        entries: List<ZipEntryPayload>,
        identity: SigningIdentity,
        outputApk: File
    ) {
        // 1. Filter out any old signature files
        val cleanEntries = entries.filterNot { isOldSignatureFile(it.name) }

        // 2. Build JAR v1 signature files (MANIFEST.MF, DOSPATCH.SF, DOSPATCH.RSA)
        val manifestBytes = buildManifestMf(cleanEntries)
        val sfBytes = buildSignatureSf(cleanEntries, manifestBytes)
        val rsaBytes = buildPkcs7SignedData(sfBytes, identity)

        val allEntries = ArrayList<ZipEntryPayload>(cleanEntries.size + 3).apply {
            add(ZipEntryPayload("META-INF/MANIFEST.MF", manifestBytes, stored = false))
            add(ZipEntryPayload("META-INF/DOSPATCH.SF", sfBytes, stored = false))
            add(ZipEntryPayload("META-INF/DOSPATCH.RSA", rsaBytes, stored = false))
            addAll(cleanEntries)
        }

        // 3. Write ZIP with strict 4-byte alignment (and 4096-byte page alignment for uncompressed .so)
        val tempZip = File(outputApk.parentFile, outputApk.name + ".unsigned.tmp")
        writeAlignedZip(allEntries, tempZip)

        // 4. Inject APK Signature Scheme v2 Signing Block
        applyApkSignatureV2(tempZip, outputApk, identity)
        tempZip.delete()
    }

    fun isOldSignatureFile(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val rest = name.substring("META-INF/".length)
        if (rest.contains('/')) return false
        val upper = rest.uppercase(Locale.ROOT)
        return upper == "MANIFEST.MF" ||
            upper.endsWith(".SF") ||
            upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") ||
            upper.endsWith(".EC") ||
            upper.startsWith("SIG-")
    }

    private fun buildManifestMf(entries: List<ZipEntryPayload>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val sb = StringBuilder(entries.size * 110 + 128)
        sb.append("Manifest-Version: 1.0\r\n")
        sb.append("Created-By: Domains of Shame Android Patcher 1.0\r\n\r\n")
        for (e in entries) {
            val digestB64 = b64(md.digest(e.data))
            sb.append("Name: ").append(e.name).append("\r\n")
            sb.append("SHA-256-Digest: ").append(digestB64).append("\r\n\r\n")
        }
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun buildSignatureSf(entries: List<ZipEntryPayload>, manifestBytes: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val manifestDigest = b64(md.digest(manifestBytes))
        val sb = StringBuilder(entries.size * 110 + 200)
        sb.append("Signature-Version: 1.0\r\n")
        sb.append("Created-By: Domains of Shame Android Patcher 1.0\r\n")
        sb.append("X-Android-APK-Signed: 2\r\n")
        sb.append("SHA-256-Digest-Manifest: ").append(manifestDigest).append("\r\n\r\n")
        for (e in entries) {
            val section = "Name: ${e.name}\r\nSHA-256-Digest: ${b64(md.digest(e.data))}\r\n\r\n"
            val sectionDigest = b64(md.digest(section.toByteArray(Charsets.UTF_8)))
            sb.append("Name: ").append(e.name).append("\r\n")
            sb.append("SHA-256-Digest: ").append(sectionDigest).append("\r\n\r\n")
        }
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun writeAlignedZip(entries: List<ZipEntryPayload>, outFile: File) {
        data class CdRecord(
            val nameBytes: ByteArray,
            val method: Int,
            val crc: Long,
            val compSize: Long,
            val uncompSize: Long,
            val localOffset: Long
        )

        val records = ArrayList<CdRecord>(entries.size)
        outFile.outputStream().buffered().use { out ->
            var offset = 0L

            for (entry in entries) {
                val nameBytes = entry.name.toByteArray(Charsets.UTF_8)
                val crc = CRC32().apply { update(entry.data) }.value
                val uncompSize = entry.data.size.toLong()
                val method: Int
                val payload: ByteArray

                if (entry.stored || entry.data.isEmpty()) {
                    method = 0 // STORED
                    payload = entry.data
                } else {
                    val deflated = deflateRaw(entry.data)
                    if (deflated.size < entry.data.size) {
                        method = 8 // DEFLATED
                        payload = deflated
                    } else {
                        method = 0
                        payload = entry.data
                    }
                }

                // Compute alignment padding for STORED entries (4096 for .so, 4 for resources.arsc & others)
                val align = if (method == 0) {
                    if (entry.name.endsWith(".so")) 4096 else 4
                } else 1
                val headerSizeNoExtra = 30L + nameBytes.size
                val dataOffset = offset + headerSizeNoExtra
                val padLen = if (align > 1) {
                    val rem = (dataOffset % align).toInt()
                    if (rem == 0) 0 else (align - rem)
                } else 0

                val localOffset = offset
                val lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN)
                lfh.putInt(0x04034b50) // Local file header signature
                lfh.putShort(20) // Version needed
                lfh.putShort(0) // Flags
                lfh.putShort(method.toShort())
                lfh.putShort(0) // Mod time
                lfh.putShort(0x4A21.toShort()) // Mod date
                lfh.putInt(crc.toInt())
                lfh.putInt(payload.size)
                lfh.putInt(uncompSize.toInt())
                lfh.putShort(nameBytes.size.toShort())
                lfh.putShort(padLen.toShort())

                out.write(lfh.array())
                out.write(nameBytes)
                if (padLen > 0) out.write(ByteArray(padLen))
                out.write(payload)

                offset += 30L + nameBytes.size + padLen + payload.size
                records.add(CdRecord(nameBytes, method, crc, payload.size.toLong(), uncompSize, localOffset))
            }

            val cdStart = offset
            var cdSize = 0L
            for (r in records) {
                val cdfh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN)
                cdfh.putInt(0x02014b50) // Central dir header signature
                cdfh.putShort(20) // Version made by
                cdfh.putShort(20) // Version needed
                cdfh.putShort(0) // Flags
                cdfh.putShort(r.method.toShort())
                cdfh.putShort(0) // Mod time
                cdfh.putShort(0x4A21.toShort()) // Mod date
                cdfh.putInt(r.crc.toInt())
                cdfh.putInt(r.compSize.toInt())
                cdfh.putInt(r.uncompSize.toInt())
                cdfh.putShort(r.nameBytes.size.toShort())
                cdfh.putShort(0) // Extra len
                cdfh.putShort(0) // Comment len
                cdfh.putShort(0) // Disk start
                cdfh.putShort(0) // Internal attrs
                cdfh.putInt(0) // External attrs
                cdfh.putInt(r.localOffset.toInt())

                out.write(cdfh.array())
                out.write(r.nameBytes)
                cdSize += 46L + r.nameBytes.size
            }

            val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
            eocd.putInt(0x06054b50) // EOCD signature
            eocd.putShort(0)
            eocd.putShort(0)
            eocd.putShort(records.size.toShort())
            eocd.putShort(records.size.toShort())
            eocd.putInt(cdSize.toInt())
            eocd.putInt(cdStart.toInt())
            eocd.putShort(0)
            out.write(eocd.array())
        }
    }

    private fun applyApkSignatureV2(unsignedZip: File, signedApk: File, identity: SigningIdentity) {
        val raf = RandomAccessFile(unsignedZip, "r")
        val fileSize = raf.length()
        val eocdOffset = findEocdOffset(raf, fileSize)
        val eocdSize = (fileSize - eocdOffset).toInt()
        val eocd = ByteArray(eocdSize)
        raf.seek(eocdOffset)
        raf.readFully(eocd)

        val eocdBuf = ByteBuffer.wrap(eocd).order(ByteOrder.LITTLE_ENDIAN)
        val cdSize = eocdBuf.getInt(12).toLong() and 0xFFFFFFFFL
        val cdOffset = eocdBuf.getInt(16).toLong() and 0xFFFFFFFFL

        val cdBytes = ByteArray(cdSize.toInt())
        raf.seek(cdOffset)
        raf.readFully(cdBytes)

        // Compute APK Signature Scheme v2 chunked SHA-256 digest over:
        // Section 1: ZIP entries [0 .. cdOffset)
        // Section 3: Central Directory [cdOffset .. eocdOffset)
        // Section 4: EOCD with cdOffset pointing to start of Central Directory (actually original cdOffset before insertion!)
        val eocdForDigest = eocd.copyOf()
        ByteBuffer.wrap(eocdForDigest).order(ByteOrder.LITTLE_ENDIAN).putInt(16, cdOffset.toInt())

        val chunkDigests = ArrayList<ByteArray>()
        hashFileRangeChunks(raf, 0L, cdOffset, chunkDigests)
        hashByteArrayChunks(cdBytes, chunkDigests)
        hashByteArrayChunks(eocdForDigest, chunkDigests)

        val topDigest = computeTopLevelDigest(chunkDigests)

        // Build v2 signedData per official APK Signature Scheme v2 spec:
        // signedData = LP(digests) || LP(certificates) || LP(additional_attributes)
        // where digests = LP(uint32 algId || LP(digest)), certificates = LP(certDer)
        val digestEntry = lengthPrefixed(
            ByteBuffer.allocate(4 + 4 + topDigest.size).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(SIG_ALG_RSA_PKCS1_V1_5_WITH_SHA256)
                .putInt(topDigest.size)
                .put(topDigest)
                .array()
        )
        val certEntry = lengthPrefixed(identity.certDer)
        val additionalAttrs = ByteArray(0)

        val signedData = ByteArrayOutputStream().apply {
            write(lengthPrefixed(digestEntry))
            write(lengthPrefixed(certEntry))
            write(lengthPrefixed(additionalAttrs))
        }.toByteArray()

        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(identity.privateKey)
        sig.update(signedData)
        val signatureBytes = sig.sign()

        val signatureEntry = lengthPrefixed(
            ByteBuffer.allocate(4 + 4 + signatureBytes.size).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(SIG_ALG_RSA_PKCS1_V1_5_WITH_SHA256)
                .putInt(signatureBytes.size)
                .put(signatureBytes)
                .array()
        )
        val pubKeyDer = identity.certificate.publicKey.encoded

        val signer = ByteArrayOutputStream().apply {
            write(lengthPrefixed(signedData))
            write(lengthPrefixed(signatureEntry))
            write(lengthPrefixed(pubKeyDer))
        }.toByteArray()

        val v2SchemeValue = lengthPrefixed(lengthPrefixed(signer))

        // Build APK Signing Block (padded to multiple of 4096 bytes for clean alignment)
        val v2PairSize = 8L + 4L + v2SchemeValue.size // uint64 length + uint32 id + value
        val rawBlockSize = 8L + v2PairSize + 8L + 16L // size1 + pair + size2 + magic
        // Optional Verity/Padding ID 0x42726577 if needed to align to 4096 bytes
        val remainder = (rawBlockSize % 4096L).toInt()
        val padPairBytes = if (remainder != 0) {
            val need = (4096 - remainder).let { if (it < 12) it + 4096 else it }
            val padValLen = need - 12
            ByteBuffer.allocate(need).order(ByteOrder.LITTLE_ENDIAN).apply {
                putLong((4 + padValLen).toLong())
                putInt(0x42726577) // VERITY_PADDING_BLOCK_ID
                put(ByteArray(padValLen))
            }.array()
        } else ByteArray(0)

        val sizeOfBlockField = v2PairSize + padPairBytes.size + 8L + 16L
        val signingBlock = ByteArrayOutputStream().apply {
            write(leLong(sizeOfBlockField))
            write(leLong(4L + v2SchemeValue.size))
            write(leInt(APK_SIGNATURE_SCHEME_V2_BLOCK_ID))
            write(v2SchemeValue)
            if (padPairBytes.isNotEmpty()) write(padPairBytes)
            write(leLong(sizeOfBlockField))
            write(leLong(APK_SIG_BLOCK_MAGIC_LO))
            write(leLong(APK_SIG_BLOCK_MAGIC_HI))
        }.toByteArray()

        val newCdOffset = cdOffset + signingBlock.size
        val updatedEocd = eocd.copyOf()
        ByteBuffer.wrap(updatedEocd).order(ByteOrder.LITTLE_ENDIAN).putInt(16, newCdOffset.toInt())

        // Write final signed APK: [Section 1] + [APK Signing Block] + [Central Directory] + [Updated EOCD]
        signedApk.outputStream().buffered().use { out ->
            raf.seek(0L)
            val copyBuf = ByteArray(65536)
            var remaining = cdOffset
            while (remaining > 0) {
                val toRead = minOf(remaining, copyBuf.size.toLong()).toInt()
                val n = raf.read(copyBuf, 0, toRead)
                if (n <= 0) break
                out.write(copyBuf, 0, n)
                remaining -= n
            }
            out.write(signingBlock)
            out.write(cdBytes)
            out.write(updatedEocd)
        }
        raf.close()
    }

    private fun hashFileRangeChunks(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        outDigests: MutableList<ByteArray>
    ) {
        var pos = offset
        var remaining = length
        val chunkBuf = ByteArray(CHUNK_SIZE_BYTES)
        val md = MessageDigest.getInstance("SHA-256")
        while (remaining > 0) {
            val chunkLen = minOf(remaining, CHUNK_SIZE_BYTES.toLong()).toInt()
            raf.seek(pos)
            raf.readFully(chunkBuf, 0, chunkLen)
            md.reset()
            md.update(0xa5.toByte())
            md.update(leInt(chunkLen))
            md.update(chunkBuf, 0, chunkLen)
            outDigests.add(md.digest())
            pos += chunkLen
            remaining -= chunkLen
        }
    }

    private fun hashByteArrayChunks(data: ByteArray, outDigests: MutableList<ByteArray>) {
        var pos = 0
        val md = MessageDigest.getInstance("SHA-256")
        while (pos < data.size) {
            val chunkLen = minOf(data.size - pos, CHUNK_SIZE_BYTES)
            md.reset()
            md.update(0xa5.toByte())
            md.update(leInt(chunkLen))
            md.update(data, pos, chunkLen)
            outDigests.add(md.digest())
            pos += chunkLen
        }
    }

    private fun computeTopLevelDigest(chunkDigests: List<ByteArray>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(0x5a.toByte())
        md.update(leInt(chunkDigests.size))
        for (d in chunkDigests) md.update(d)
        return md.digest()
    }

    private fun findEocdOffset(raf: RandomAccessFile, fileSize: Long): Long {
        val maxSearch = minOf(fileSize, 65557L).toInt()
        val tail = ByteArray(maxSearch)
        raf.seek(fileSize - maxSearch)
        raf.readFully(tail)
        for (i in maxSearch - 22 downTo 0) {
            if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() &&
                tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
            ) {
                return (fileSize - maxSearch) + i
            }
        }
        throw IllegalStateException("ZIP EOCD not found")
    }

    private fun deflateRaw(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        deflater.setInput(input)
        deflater.finish()
        val out = ByteArrayOutputStream(input.size)
        val buf = ByteArray(16384)
        while (!deflater.finished()) {
            val n = deflater.deflate(buf)
            if (n > 0) out.write(buf, 0, n)
        }
        deflater.end()
        return out.toByteArray()
    }

    private fun lengthPrefixed(data: ByteArray): ByteArray {
        val bb = ByteBuffer.allocate(4 + data.size).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(data.size)
        bb.put(data)
        return bb.array()
    }

    private fun leInt(v: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()

    private fun leLong(v: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()

    private fun b64(bytes: ByteArray): String =
        Base64.getEncoder().encodeToString(bytes)

    // -------------------------------------------------------------------------
    // Minimal RFC 5280 X.509 v3 Certificate & RFC 5652 PKCS#7 SignedData DER builder
    // (Zero external crypto libraries needed; works on Android API 26-36 + JVM 17/21)
    // -------------------------------------------------------------------------

    private val OID_SHA256_WITH_RSA = byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x0b)
    private val OID_RSA_ENCRYPTION = byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x01)
    private val OID_SHA256 = byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)
    private val OID_PKCS7_SIGNED_DATA = byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x07, 0x02)
    private val OID_PKCS7_DATA = byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x07, 0x01)
    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_O = byteArrayOf(0x55, 0x04, 0x0a)

    private fun buildSelfSignedX509V3Cert(kp: KeyPair): ByteArray {
        val version = derTagged(0xA0, derInt(BigInteger.valueOf(2))) // v3
        val serial = derInt(BigInteger(63, SecureRandom()).abs().add(BigInteger.ONE))
        val sigAlg = derSeq(derOid(OID_SHA256_WITH_RSA), derNull())
        val dn = buildDistinguishedName("Domains of Shame Patcher", "DomainsOfShame")

        val now = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply { add(Calendar.DAY_OF_YEAR, -1) }.time
        val future = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply { add(Calendar.YEAR, 20) }.time
        val validity = derSeq(derTime(now), derTime(future))
        val spki = kp.public.encoded // Already DER SubjectPublicKeyInfo

        val tbsCert = derSeq(version, serial, sigAlg, dn, validity, dn, spki)

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(kp.private)
        signer.update(tbsCert)
        val sigBytes = signer.sign()

        return derSeq(tbsCert, sigAlg, derBitString(sigBytes))
    }

    private fun buildPkcs7SignedData(sfBytes: ByteArray, identity: SigningIdentity): ByteArray {
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(identity.privateKey)
        signer.update(sfBytes)
        val sigBytes = signer.sign()

        val digestAlgId = derSeq(derOid(OID_SHA256), derNull())
        val digestAlgs = derSet(digestAlgId)
        val encapContentInfo = derSeq(derOid(OID_PKCS7_DATA))
        val certs = derTagged(0xA0, identity.certDer)

        val issuerDn = identity.certificate.issuerX500Principal.encoded
        val serialDer = derInt(identity.certificate.serialNumber)
        val issuerAndSerial = derSeq(issuerDn, serialDer)
        val sigAlgId = derSeq(derOid(OID_RSA_ENCRYPTION), derNull())

        val signerInfo = derSeq(
            derInt(BigInteger.ONE),
            issuerAndSerial,
            digestAlgId,
            sigAlgId,
            derOctetString(sigBytes)
        )
        val signerInfos = derSet(signerInfo)

        val signedData = derSeq(
            derInt(BigInteger.ONE),
            digestAlgs,
            encapContentInfo,
            certs,
            signerInfos
        )

        return derSeq(
            derOid(OID_PKCS7_SIGNED_DATA),
            derTagged(0xA0, signedData)
        )
    }

    private fun buildDistinguishedName(cn: String, org: String): ByteArray {
        val cnAttr = derSet(derSeq(derOid(OID_CN), derUtf8String(cn)))
        val orgAttr = derSet(derSeq(derOid(OID_O), derUtf8String(org)))
        return derSeq(orgAttr, cnAttr)
    }

    private fun derTime(date: Date): ByteArray {
        val cal = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply { time = date }
        return if (cal.get(Calendar.YEAR) < 2050) {
            val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            derTlv(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII)) // UTCTime
        } else {
            val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            derTlv(0x18, fmt.format(date).toByteArray(Charsets.US_ASCII)) // GeneralizedTime
        }
    }

    private fun derUtf8String(s: String): ByteArray = derTlv(0x0C, s.toByteArray(Charsets.UTF_8))
    private fun derOid(oidBytes: ByteArray): ByteArray = derTlv(0x06, oidBytes)
    private fun derNull(): ByteArray = byteArrayOf(0x05, 0x00)
    private fun derInt(v: BigInteger): ByteArray = derTlv(0x02, v.toByteArray())
    private fun derOctetString(b: ByteArray): ByteArray = derTlv(0x04, b)
    private fun derBitString(b: ByteArray): ByteArray = derTlv(0x03, byteArrayOf(0x00) + b)
    private fun derTagged(tag: Int, content: ByteArray): ByteArray = derTlv(tag, content)
    private fun derSet(vararg items: ByteArray): ByteArray = derTlv(0x31, concat(*items))
    private fun derSeq(vararg items: ByteArray): ByteArray = derTlv(0x30, concat(*items))

    private fun derTlv(tag: Int, content: ByteArray): ByteArray {
        val len = content.size
        val lenBytes = when {
            len < 128 -> byteArrayOf(len.toByte())
            len < 256 -> byteArrayOf(0x81.toByte(), len.toByte())
            len < 65536 -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
            else -> byteArrayOf(0x83.toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte())
        }
        return byteArrayOf(tag.toByte()) + lenBytes + content
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, pos, a.size)
            pos += a.size
        }
        return out
    }
}
