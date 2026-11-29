"""
Certificate checking functionality
Detects certificates with private keys and extracts metadata
"""

import logging
from typing import Any, ClassVar

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from snaffler.utils.logger import DB_TIMESTAMP_FMT

logger = logging.getLogger("snaffler")


class CertificateChecker:
    """Check certificate files for private keys and extract metadata"""

    # Default password list for cracking protected certs
    DEFAULT_PASSWORDS: ClassVar[list[str]] = [
        "",  # Try blank password first
        "password",
        "Password",
        "PASSWORD",
        "changeit",
        "changeme",
        "admin",
        "root",
        "123456",
        "password123",
    ]

    def __init__(self, custom_passwords: list[str] | None = None) -> None:
        """
        Initialize certificate checker

        Args:
            custom_passwords: Optional list of passwords to try.
                              If provided, replaces the built-in defaults.
        """
        if custom_passwords is not None:
            self.passwords = list(custom_passwords)
        else:
            self.passwords = self.DEFAULT_PASSWORDS.copy()

    def check_certificate(self, cert_data: bytes, filename: str) -> list[str]:
        """
        Check a certificate file for private keys and extract metadata

        Args:
            cert_data: Raw certificate file contents
            filename: Original filename (used as password guess)

        Returns:
            List of match reasons describing what was found
        """
        match_reasons: list[str] = []

        # Add filename without extension as password candidate
        passwords_to_try = self.passwords.copy()
        if "." in filename:
            filename_password = filename.rsplit(".", 1)[0]
            passwords_to_try.append(filename_password)

        # Try to parse the certificate
        cert, private_key, password_used = self._parse_certificate(cert_data, passwords_to_try, filename)

        if cert is None and private_key is None:
            return match_reasons  # Could not parse

        # Check for private key
        if private_key is not None:
            match_reasons.append("HasPrivateKey")

            # Report password status
            if password_used is None:
                match_reasons.append("NoPasswordRequired")
            elif password_used == "":
                match_reasons.append("PasswordBlank")
            else:
                match_reasons.append(f"PasswordCracked:{password_used}")

            # Extract certificate metadata
            match_reasons.extend(self._extract_cert_info(cert))
        else:
            # No private key found
            logger.debug(f"Certificate {filename} has no private key")

        return match_reasons

    def _parse_certificate(self, cert_data: bytes, passwords: list[str], filename: str) -> tuple[Any, Any, str | None]:
        """
        Try to parse certificate with various methods

        Returns:
            Tuple of (certificate, private_key, password_used)
        """
        # Try PEM format first (most common — includes standalone key files)
        cert, private_key, password_used = self._try_parse_pem(cert_data, passwords)
        if cert is not None or private_key is not None:
            return cert, private_key, password_used

        # Try PKCS#12/PFX format (.pfx, .p12, .pkcs12)
        cert, private_key, password_used = self._try_parse_pkcs12(cert_data, passwords)
        if cert is not None or private_key is not None:
            return cert, private_key, password_used

        # Try DER format (private key + certificate)
        cert, private_key, password_used = self._try_parse_der(cert_data, passwords)
        if cert is not None or private_key is not None:
            return cert, private_key, password_used

        logger.debug(f"Could not parse certificate {filename} in any known format")
        return None, None, None

    def _try_parse_pem(self, cert_data: bytes, passwords: list[str]) -> tuple[Any, Any, str | None]:
        """Try to parse as PEM format (certificate and/or private key)."""
        cert = None
        private_key = None
        password_used = None

        # Try to load certificate (may not be present in standalone key files)
        try:
            cert = x509.load_pem_x509_certificate(cert_data, default_backend())
        except Exception:
            pass

        # Try to load private key independently of certificate
        try:
            private_key = serialization.load_pem_private_key(cert_data, password=None, backend=default_backend())
            password_used = None
        except (ValueError, TypeError, UnsupportedAlgorithm):
            # Try with passwords
            for pwd in passwords:
                try:
                    private_key = serialization.load_pem_private_key(
                        cert_data, password=pwd.encode("utf-8"), backend=default_backend()
                    )
                    password_used = pwd
                    break
                except Exception:
                    continue
        except Exception:
            pass

        if cert is not None or private_key is not None:
            return cert, private_key, password_used
        return None, None, None

    def _try_parse_pkcs12(self, cert_data: bytes, passwords: list[str]) -> tuple[Any, Any, str | None]:
        """Try to parse as PKCS#12/PFX format"""
        # Try without password first
        try:
            private_key, cert, _additional_certs = pkcs12.load_key_and_certificates(
                cert_data, password=None, backend=default_backend()
            )
            return cert, private_key, None
        except Exception:
            pass

        # Try with passwords
        for pwd in passwords:
            try:
                private_key, cert, _additional_certs = pkcs12.load_key_and_certificates(
                    cert_data, password=pwd.encode("utf-8"), backend=default_backend()
                )
                return cert, private_key, pwd
            except Exception:
                continue

        return None, None, None

    def _try_parse_der(self, cert_data: bytes, passwords: list[str]) -> tuple[Any, Any, str | None]:
        """Try to parse as DER format (private key and/or certificate)."""
        # Try DER private key (unencrypted)
        try:
            private_key = serialization.load_der_private_key(cert_data, password=None, backend=default_backend())
            return None, private_key, None
        except Exception:
            pass

        # Try DER private key (encrypted, brute-force passwords)
        for pwd in passwords:
            try:
                private_key = serialization.load_der_private_key(
                    cert_data, password=pwd.encode("utf-8"), backend=default_backend()
                )
                return None, private_key, pwd
            except Exception:
                continue

        # Try DER x509 certificate
        try:
            cert = x509.load_der_x509_certificate(cert_data, default_backend())
            return cert, None, None
        except Exception as e:
            logger.debug(f"DER parsing failed: {e}")
            return None, None, None

    def _extract_cert_info(self, cert: x509.Certificate) -> list[str]:
        """Extract metadata from certificate"""
        info = []

        # Subject
        try:
            subject = cert.subject.rfc4514_string()
            info.append(f"Subject:{subject}")
        except Exception:
            pass

        # Issuer
        try:
            issuer = cert.issuer.rfc4514_string()
            info.append(f"Issuer:{issuer}")
        except Exception:
            pass

        # Expiry
        try:
            # Use UTC-aware version to avoid deprecation warning
            if hasattr(cert, "not_valid_after_utc"):
                expiry = cert.not_valid_after_utc.strftime(DB_TIMESTAMP_FMT)
            else:
                expiry = cert.not_valid_after.strftime(DB_TIMESTAMP_FMT)
            info.append(f"Expiry:{expiry}")
        except Exception:
            pass

        # Extensions
        try:
            # Basic Constraints
            try:
                basic_constraints = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS)
                if basic_constraints.value.ca:  # type: ignore[attr-defined]
                    info.append("IsCACert")
            except x509.ExtensionNotFound:
                pass

            # Key Usage
            try:
                key_usage = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE)
                usages = []
                if key_usage.value.digital_signature:  # type: ignore[attr-defined]
                    usages.append("DigitalSignature")
                if key_usage.value.key_encipherment:  # type: ignore[attr-defined]
                    usages.append("KeyEncipherment")
                if key_usage.value.key_cert_sign:  # type: ignore[attr-defined]
                    usages.append("KeyCertSign")
                if usages:
                    info.append(",".join(usages))
            except x509.ExtensionNotFound:
                pass

            # Enhanced Key Usage
            try:
                eku = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
                eku_names = []
                for oid in eku.value:  # type: ignore[attr-defined]
                    # Map common OIDs to friendly names
                    if oid == x509.oid.ExtendedKeyUsageOID.SERVER_AUTH:
                        eku_names.append("ServerAuth")
                    elif oid == x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH:
                        eku_names.append("ClientAuth")
                    elif oid == x509.oid.ExtendedKeyUsageOID.CODE_SIGNING:
                        eku_names.append("CodeSigning")
                    elif oid == x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION:
                        eku_names.append("EmailProtection")
                    else:
                        eku_names.append(oid.dotted_string)
                if eku_names:
                    info.append("|".join(eku_names))
            except x509.ExtensionNotFound:
                pass

            # Subject Alternative Names
            try:
                san = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                san_values = []
                for name in san.value:  # type: ignore[attr-defined]
                    if isinstance(name, x509.DNSName):
                        san_values.append(f"DNS:{name.value}")
                    elif isinstance(name, x509.IPAddress):
                        san_values.append(f"IP:{name.value}")
                if san_values:
                    info.append("SAN:" + ",".join(san_values[:5]))  # Limit to 5
            except x509.ExtensionNotFound:
                pass

        except Exception as e:
            logger.debug(f"Error extracting cert extensions: {e}")

        return info
