package pdi.jwt

import java.io.ByteArrayInputStream
import java.net.{URI, URISyntaxException}
import java.security.cert.{Certificate, CertificateException, CertificateFactory, X509Certificate}
import java.security.{GeneralSecurityException, MessageDigest, PublicKey}
import java.util.Base64

import pdi.jwt.exceptions.JwtValidationException

/** The X.509 members of an asymmetric [[Jwk]], RFC 7517 sections 4.6 to 4.9: `x5u`, `x5c`, `x5t`
  * and `x5t#S256`. They are public parameters, so they are written by `toJson` and `formatJwk`.
  *
  * Parsing only reads them when [[JwkParseOptions.withValidateX509Parameters]] is on, see there for
  * what is validated. This class holds the members as they are, without validating them: it is the
  * `x5u` URL, the `x5c` certificates as standard (not URL-safe) base64 of their DER form, and the
  * thumbprints as base64url.
  *
  * Get [[X509Parameters.empty]] and change it with the `with` methods, each of which returns a
  * modified copy.
  */
final class X509Parameters private (
    val url: Option[String],
    val certificateChain: Option[List[Certificate]],
    val sha1Thumbprint: Option[String],
    val sha256Thumbprint: Option[String]
) {

  /** The `x5u` member: a URL of the certificate chain. */
  def withUrl(url: Option[String]): X509Parameters =
    new X509Parameters(url, certificateChain, sha1Thumbprint, sha256Thumbprint)

  /** The `x5c` member: the certificates, the one of the key first. */
  def withCertificateChain(certificateChain: Option[List[Certificate]]): X509Parameters =
    new X509Parameters(url, certificateChain, sha1Thumbprint, sha256Thumbprint)

  /** The `x5t` member: the base64url SHA-1 thumbprint of the DER form of the certificate. */
  def withSha1Thumbprint(sha1Thumbprint: Option[String]): X509Parameters =
    new X509Parameters(url, certificateChain, sha1Thumbprint, sha256Thumbprint)

  /** The `x5t#S256` member: the base64url SHA-256 thumbprint of the DER form of the certificate. */
  def withSha256Thumbprint(sha256Thumbprint: Option[String]): X509Parameters =
    new X509Parameters(url, certificateChain, sha1Thumbprint, sha256Thumbprint)

  private[jwt] def jsonMembers: Seq[(String, JwkValue)] =
    Seq[(String, Option[JwkValue])](
      "x5u" -> url.map(JwkValue.Str(_)),
      "x5c" -> certificateChain.map(chain =>
        JwkValue.Strs(chain.map(c => Base64.getEncoder.encodeToString(c.getEncoded)))
      ),
      "x5t" -> sha1Thumbprint.map(JwkValue.Str(_)),
      "x5t#S256" -> sha256Thumbprint.map(JwkValue.Str(_))
    ).collect { case (name, Some(value)) => name -> value }

  override def equals(other: Any): Boolean = other match {
    case that: X509Parameters =>
      url == that.url && certificateChain == that.certificateChain &&
      sha1Thumbprint == that.sha1Thumbprint && sha256Thumbprint == that.sha256Thumbprint
    case _ => false
  }

  override def hashCode(): Int =
    (url, certificateChain, sha1Thumbprint, sha256Thumbprint).hashCode()

  override def toString: String =
    s"X509Parameters($url,$certificateChain,$sha1Thumbprint,$sha256Thumbprint)"
}

object X509Parameters {

  /** No member. */
  val empty: X509Parameters = new X509Parameters(None, None, None, None)

  private val Sha1Length = 20
  private val Sha256Length = 32

  private val names = Seq("x5u", "x5c", "x5t", "x5t#S256")

  /** A symmetric key must not have any X.509 member.
    *
    * @throws JwtValidationException
    *   if there is one
    */
  private[jwt] def requireAbsent(
      member: String => Option[String],
      listMember: String => Option[List[String]]
  ): Unit =
    names.foreach { name =>
      val present = if (name == "x5c") listMember(name).isDefined else member(name).isDefined
      if (present)
        throw new JwtValidationException(s"The [$name] member is not allowed on a symmetric key.")
    }

  /** Read and validate the members, for the key with this public key.
    *
    * `x5u` must be an absolute `https` URI. `x5c` must be a non-empty array of standard base64 DER
    * X.509 certificates, each certified by the next, the first holding the public key of the JWK.
    * `x5t` and `x5t#S256` must be base64url of a 20 and a 32 bytes digest, and when there is a
    * `x5c` they must be the digests of its first certificate. Without a `x5c`, a thumbprint can
    * only be checked for its form. Neither the validity period of the certificates nor their trust
    * is checked.
    *
    * @throws JwtValidationException
    *   if a member is not valid
    */
  private[jwt] def read(
      member: String => Option[String],
      listMember: String => Option[List[String]],
      publicKey: => PublicKey
  ): Option[X509Parameters] = {
    val url = member("x5u").map { value =>
      val uri =
        try new URI(value)
        catch {
          case e: URISyntaxException =>
            throw new JwtValidationException(
              s"The [x5u] member is not a valid URI: ${e.getReason}."
            )
        }
      if (!uri.isAbsolute || !"https".equalsIgnoreCase(uri.getScheme) || uri.getHost == null)
        throw new JwtValidationException("The [x5u] member must be an absolute https URL.")
      value
    }
    val chain = listMember("x5c").map { values =>
      if (values.isEmpty) throw new JwtValidationException("The [x5c] member is empty.")
      val der = values.map { value =>
        try Base64.getDecoder.decode(value)
        catch {
          case _: IllegalArgumentException =>
            throw new JwtValidationException(
              "The [x5c] member must have standard base64 certificates."
            )
        }
      }
      (der, parseChain(der))
    }
    def thumbprint(name: String, length: Int, algorithm: String): Option[String] =
      member(name).map { value =>
        val bytes = JwtUtils.decodeFixed(name, value, length)
        chain.foreach { case (der, _) =>
          val expected = MessageDigest.getInstance(algorithm).digest(der.head)
          if (!MessageDigest.isEqual(bytes, expected))
            throw new JwtValidationException(
              s"The [$name] member is not the thumbprint of the first certificate of [x5c]."
            )
        }
        value
      }
    val sha1 = thumbprint("x5t", Sha1Length, "SHA-1")
    val sha256 = thumbprint("x5t#S256", Sha256Length, "SHA-256")
    chain.foreach { case (_, certificates) =>
      if (!certificates.head.getPublicKey.getEncoded.sameElements(publicKey.getEncoded))
        throw new JwtValidationException(
          "The first certificate of [x5c] does not hold the public key of the JWK."
        )
    }
    if (url.isEmpty && chain.isEmpty && sha1.isEmpty && sha256.isEmpty) None
    else Some(new X509Parameters(url, chain.map(_._2), sha1, sha256))
  }

  private def parseChain(der: List[Array[Byte]]): List[X509Certificate] = {
    val factory = CertificateFactory.getInstance("X.509")
    val certificates =
      try
        der.map(bytes =>
          factory.generateCertificate(new ByteArrayInputStream(bytes)).asInstanceOf[X509Certificate]
        )
      catch {
        case e: CertificateException =>
          throw new JwtValidationException(
            s"The [x5c] member has an invalid certificate: ${e.getMessage}"
          )
      }
    certificates.zip(certificates.drop(1)).foreach { case (certificate, issuer) =>
      try certificate.verify(issuer.getPublicKey)
      catch {
        case _: GeneralSecurityException =>
          throw new JwtValidationException(
            "A certificate of [x5c] is not certified by the next one."
          )
      }
    }
    certificates
  }
}
