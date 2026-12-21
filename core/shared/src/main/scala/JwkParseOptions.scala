package pdi.jwt

/** Options for parsing a [[Jwk]] or a [[JwkSet]] from JSON, see `parseJwk` and `parseJwkSet` in the
  * JSON modules.
  *
  * Start from [[JwkParseOptions.strict]] or [[JwkParseOptions.lenient]] and change them with the
  * `with` methods, each of which returns a modified copy. There is deliberately no default, so that
  * the starting point is a choice, and no constructor and no `apply`, so that options can be added
  * in the future without breaking existing code.
  */
final class JwkParseOptions private (
    val rejectInvalid: Boolean,
    val rejectUnsupported: Boolean,
    val validateX509Parameters: Boolean
) {

  /** Whether parsing throws when it meets a key that is invalid.
    *
    * Invalid means that the key can not be read: a member that is required is missing or is not of
    * the right type, or the cryptographic material failed validation, such as a parameter that can
    * not be decoded or is of the wrong length, a point that is not on its curve, a key the JDK
    * refuses, or a private key that does not match the public key. A value of a JWK Set that is not
    * a JSON object is invalid too. When `true`, parsing throws the exception that reading the key
    * failed with, e.g. a `JwtNonStringException` or a `JwtValidationException`. When `false`, such
    * a key is kept as an [[InvalidJwk]] that can not be used.
    */
  def withRejectInvalid(rejectInvalid: Boolean): JwkParseOptions =
    new JwkParseOptions(rejectInvalid, rejectUnsupported, validateX509Parameters)

  /** Whether parsing throws when it meets a key that is not supported.
    *
    * When `true`, parsing throws a `JwtNonSupportedAlgorithm` for a key type or algorithm, or a
    * `JwtNonSupportedCurve` for a curve, that is not supported. When `false`, such a key is kept as
    * an [[UnsupportedJwk]] that can not be used.
    */
  def withRejectUnsupported(rejectUnsupported: Boolean): JwkParseOptions =
    new JwkParseOptions(rejectInvalid, rejectUnsupported, validateX509Parameters)

  /** Whether to read and validate the X.509 members `x5u`, `x5c`, `x5t` and `x5t#S256`, which is
    * `false` by default. When `false`, they are ignored.
    *
    * When `true`, they are read into [[Jwk.x509Parameters]] of an asymmetric key. A member of the
    * wrong type, or that is not valid, makes the key invalid, see [[withRejectInvalid]]: `x5u` must
    * be an absolute `https` URL, `x5c` a non-empty array of standard base64 DER certificates each
    * certified by the next, the first one holding the public key of the JWK, and `x5t` and
    * `x5t#S256` the base64url SHA-1 and SHA-256 digests of that first certificate. Without `x5c`, a
    * thumbprint can only be checked for its form. The validity period and the trust of the
    * certificates are not checked, nor is `x5u` fetched. The members are not allowed on a symmetric
    * key, which is then invalid.
    */
  def withValidateX509Parameters(validateX509Parameters: Boolean): JwkParseOptions =
    new JwkParseOptions(rejectInvalid, rejectUnsupported, validateX509Parameters)

  override def equals(other: Any): Boolean = other match {
    case that: JwkParseOptions =>
      rejectInvalid == that.rejectInvalid && rejectUnsupported == that.rejectUnsupported &&
      validateX509Parameters == that.validateX509Parameters
    case _ => false
  }

  override def hashCode(): Int =
    (rejectInvalid, rejectUnsupported, validateX509Parameters).hashCode()

  override def toString: String =
    s"JwkParseOptions(rejectInvalid=$rejectInvalid, rejectUnsupported=$rejectUnsupported, validateX509Parameters=$validateX509Parameters)"
}

object JwkParseOptions {

  /** Strict: parsing throws for a key that is invalid or not supported. This is what `parseJwk`
    * uses when it is not given options.
    */
  val strict: JwkParseOptions =
    new JwkParseOptions(
      rejectInvalid = true,
      rejectUnsupported = true,
      validateX509Parameters = false
    )

  /** Lenient: a key that is invalid or not supported is kept as an [[InvalidJwk]] or an
    * [[UnsupportedJwk]], which fails with the reason when it is selected to verify a token. This is
    * what `parseJwkSet` uses when it is not given options, as RFC 7517 section 5 has a JWK Set
    * ignore the keys that it can not use.
    */
  val lenient: JwkParseOptions =
    new JwkParseOptions(
      rejectInvalid = false,
      rejectUnsupported = false,
      validateX509Parameters = false
    )
}
