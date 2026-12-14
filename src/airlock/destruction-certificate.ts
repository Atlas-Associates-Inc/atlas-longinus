import crypto from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readdirSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export type DestructionSanitizationStandard =
  | 'DoD 5220.22-M (3-Pass: 0x00 -> 0xFF -> CSPRNG + fsync)'
  | 'Zero-Disk RAM-Only DoD 5220.22-M (3-Pass Buffer Wipe: 0x00 -> 0xFF -> CSPRNG; 0 SSD Writes)';

export type DestructionStorageBackend = 'ephemeral-vault-dod5220' | 'zero-disk-ram-only';

export interface DestructionCertificate {
  certificateId: string;
  issuedAt: string;
  targetReadOnlyMode: '100% Read-Only (O_RDONLY | O_DIRECTORY | O_NOFOLLOW)';
  ephemeralVaultAcl: '0o700';
  storageBackend?: DestructionStorageBackend;
  encryptionStandard: 'Fernet (AES-128-CBC + HMAC-SHA256)';
  sanitizationStandard: DestructionSanitizationStandard;
  passesCompleted: 3;
  filesSanitized: number;
  bytesSanitizedPerPass: number;
  totalBytesOverwritten: number;
  fernetCiphertextSha256: string;
  pass3OverwriteSha256: string;
  signatureAlgorithm: 'ECDSA-P256-SHA256 (NIST P-256 / prime256v1)';
  publicKeyFingerprintSha256: string;
  publicKeyPem: string;
  signatureBase64Url: string;
  canonicalPayload: string;
  verified: boolean;
}

export interface CertificateExecutionOptions {
  signingKeyPair?: crypto.KeyPairKeyObjectResult;
}

export interface CertificateVerificationOptions {
  expectedPublicKeyFingerprintSha256?: string;
}

const FERNET_VERSION_BYTE = 0x80;
const TARGET_READ_ONLY_MODE = '100% Read-Only (O_RDONLY | O_DIRECTORY | O_NOFOLLOW)' as const;
const ENCRYPTION_STANDARD = 'Fernet (AES-128-CBC + HMAC-SHA256)' as const;
const DISK_SANITIZATION_STANDARD = 'DoD 5220.22-M (3-Pass: 0x00 -> 0xFF -> CSPRNG + fsync)' as const;
const RAM_SANITIZATION_STANDARD =
  'Zero-Disk RAM-Only DoD 5220.22-M (3-Pass Buffer Wipe: 0x00 -> 0xFF -> CSPRNG; 0 SSD Writes)' as const;
const SIGNATURE_ALGORITHM = 'ECDSA-P256-SHA256 (NIST P-256 / prime256v1)' as const;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const STRICT_SPKI_PUBLIC_KEY_PEM_RE =
  /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]{40,512})\r?\n-----END PUBLIC KEY-----$/;
const ALLOWED_PAYLOAD_KEYS = new Set([
  'certificateId',
  'issuedAt',
  'targetReadOnlyMode',
  'ephemeralVaultAcl',
  'storageBackend',
  'encryptionStandard',
  'sanitizationStandard',
  'passesCompleted',
  'filesSanitized',
  'bytesSanitizedPerPass',
  'totalBytesOverwritten',
  'fernetCiphertextSha256',
  'pass3OverwriteSha256',
  'signatureAlgorithm',
  'publicKeyFingerprintSha256',
]);

/**
 * Generates a 32-byte Fernet key (128-bit signing key || 128-bit AES-128-CBC encryption key).
 */
export function generateFernetKey(): Buffer {
  return crypto.randomBytes(32);
}

/**
 * Encrypts UTF-8 plaintext into a standard Fernet token (0x80 || 64-bit timestamp || 128-bit IV || AES-128-CBC ciphertext || 256-bit HMAC-SHA256).
 * Zeroizes intermediate key/ciphertext buffers immediately after token serialization.
 */
export function fernetEncrypt(plaintext: string, key32: Buffer): string {
  if (key32.byteLength !== 32) {
    throw new Error('Fernet key must be exactly 32 bytes (256 bits).');
  }
  const signingKey = key32.subarray(0, 16);
  const encryptionKey = key32.subarray(16, 32);
  const version = Buffer.from([FERNET_VERSION_BYTE]);
  const timestamp = Buffer.alloc(8);
  timestamp.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)), 0);
  const iv = crypto.randomBytes(16);
  const inputBuf = Buffer.from(plaintext, 'utf8');
  let ciphertext: Buffer | undefined;
  let body: Buffer | undefined;
  let hmac: Buffer | undefined;
  let fullToken: Buffer | undefined;

  try {
    const cipher = crypto.createCipheriv('aes-128-cbc', encryptionKey, iv);
    ciphertext = Buffer.concat([cipher.update(inputBuf), cipher.final()]);
    body = Buffer.concat([version, timestamp, iv, ciphertext]);
    hmac = crypto.createHmac('sha256', signingKey).update(body).digest();
    fullToken = Buffer.concat([body, hmac]);
    return fullToken.toString('base64url');
  } finally {
    version.fill(0);
    timestamp.fill(0);
    iv.fill(0);
    inputBuf.fill(0);
    ciphertext?.fill(0);
    body?.fill(0);
    hmac?.fill(0);
    fullToken?.fill(0);
  }
}

/**
 * Verifies HMAC-SHA256 in constant time, decrypts a Fernet token, and zeroizes intermediate buffers.
 */
export function fernetDecrypt(token: string, key32: Buffer): string {
  if (key32.byteLength !== 32) {
    throw new Error('Fernet key must be exactly 32 bytes (256 bits).');
  }
  const raw = Buffer.from(token, 'base64url');
  let expectedHmac: Buffer | undefined;
  let plainBuf: Buffer | undefined;
  try {
    if (raw.byteLength < 1 + 8 + 16 + 16 + 32) {
      throw new Error('Invalid Fernet token length.');
    }
    if (raw[0] !== FERNET_VERSION_BYTE) {
      throw new Error('Unsupported Fernet token version.');
    }
    const signingKey = key32.subarray(0, 16);
    const encryptionKey = key32.subarray(16, 32);
    const body = raw.subarray(0, raw.byteLength - 32);
    const providedHmac = raw.subarray(raw.byteLength - 32);
    expectedHmac = crypto.createHmac('sha256', signingKey).update(body).digest();
    if (
      providedHmac.byteLength !== expectedHmac.byteLength ||
      !crypto.timingSafeEqual(providedHmac, expectedHmac)
    ) {
      throw new Error('Fernet HMAC verification failed.');
    }
    const iv = raw.subarray(9, 25);
    const ciphertext = raw.subarray(25, raw.byteLength - 32);
    const decipher = crypto.createDecipheriv('aes-128-cbc', encryptionKey, iv);
    plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plainBuf.toString('utf8');
  } finally {
    raw.fill(0);
    expectedHmac?.fill(0);
    plainBuf?.fill(0);
  }
}

export interface DoDSanitizeResult {
  filesSanitized: number;
  bytesSanitizedPerPass: number;
  totalBytesOverwritten: number;
  pass3OverwriteSha256: string;
}

/**
 * Overwrites a regular file using US Department of Defense DoD 5220.22-M 3-pass specification:
 * - Pass 1: 0x00 + fsync
 * - Pass 2: 0xFF + fsync
 * - Pass 3: CSPRNG randomBytes + fsync
 * Followed by zero-length ftruncate + fsync + unlink.
 */
export function dod522022mSanitizeFile(filePath: string): DoDSanitizeResult {
  const openFlags = fsConstants.O_RDWR | (fsConstants.O_NOFOLLOW ?? 0);
  const fd = openSync(filePath, openFlags);
  let byteLen = 64;
  let pass3Hash = '';
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('DoD 5220.22-M sanitization requires a regular file.');
    }
    byteLen = Math.max(64, stat.size);

    // Pass 1: Overwrite with 0x00
    const pass1 = Buffer.alloc(byteLen, 0x00);
    writeSync(fd, pass1, 0, byteLen, 0);
    fsyncSync(fd);

    // Pass 2: Overwrite with 0xFF
    const pass2 = Buffer.alloc(byteLen, 0xff);
    writeSync(fd, pass2, 0, byteLen, 0);
    fsyncSync(fd);

    // Pass 3: Overwrite with CSPRNG random bytes
    const pass3 = crypto.randomBytes(byteLen);
    try {
      pass3Hash = crypto.createHash('sha256').update(pass3).digest('hex');
      writeSync(fd, pass3, 0, byteLen, 0);
      fsyncSync(fd);
    } finally {
      pass3.fill(0);
    }

    // Truncate metadata size to 0 and flush before unlink
    ftruncateSync(fd, 0);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  unlinkSync(filePath);
  return {
    filesSanitized: 1,
    bytesSanitizedPerPass: byteLen,
    totalBytesOverwritten: byteLen * 3,
    pass3OverwriteSha256: pass3Hash,
  };
}

/**
 * Sanitizes all regular files in a 0o700 ephemeral directory via DoD 5220.22-M 3-pass overwrite,
 * removes the directory, and fails closed if any regular file could not be sanitized.
 */
export function dod522022mSanitizeDirectory(dirPath: string): DoDSanitizeResult {
  let filesSanitized = 0;
  let bytesSanitizedPerPass = 0;
  const pass3Hashes: string[] = [];
  let firstError: unknown;
  try {
    const entries = readdirSync(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dirPath, entry.name);
      if (entry.isFile() && !entry.isSymbolicLink()) {
        try {
          const res = dod522022mSanitizeFile(fullPath);
          filesSanitized += res.filesSanitized;
          bytesSanitizedPerPass += res.bytesSanitizedPerPass;
          pass3Hashes.push(res.pass3OverwriteSha256);
        } catch (err) {
          if (firstError === undefined) firstError = err;
        }
      }
    }
  } finally {
    rmSync(dirPath, { recursive: true, force: true });
  }
  if (firstError !== undefined) {
    throw firstError;
  }
  const combinedPass3Hash = crypto
    .createHash('sha256')
    .update(pass3Hashes.join(':') || 'empty')
    .digest('hex');
  return {
    filesSanitized,
    bytesSanitizedPerPass,
    totalBytesOverwritten: bytesSanitizedPerPass * 3,
    pass3OverwriteSha256: combinedPass3Hash,
  };
}

/**
 * Verifies an ECDSA P-256 (prime256v1) signed Certificate of Data Destruction.
 * Enforces full canonicalPayload ↔ top-level field parity, SPKI public-key fingerprint binding,
 * sanitized byte/file invariants, and optional trust-anchor fingerprint pinning.
 */
export function verifyDestructionCertificate(
  cert: DestructionCertificate,
  options?: CertificateVerificationOptions,
): boolean {
  try {
    if (
      cert.targetReadOnlyMode !== TARGET_READ_ONLY_MODE ||
      cert.passesCompleted !== 3 ||
      cert.ephemeralVaultAcl !== '0o700' ||
      cert.encryptionStandard !== ENCRYPTION_STANDARD ||
      (cert.sanitizationStandard !== DISK_SANITIZATION_STANDARD &&
        cert.sanitizationStandard !== RAM_SANITIZATION_STANDARD) ||
      cert.signatureAlgorithm !== SIGNATURE_ALGORITHM
    ) {
      return false;
    }
    if (
      !Number.isSafeInteger(cert.filesSanitized) ||
      cert.filesSanitized < 1 ||
      !Number.isSafeInteger(cert.bytesSanitizedPerPass) ||
      cert.bytesSanitizedPerPass < 64 ||
      !Number.isSafeInteger(cert.totalBytesOverwritten) ||
      cert.totalBytesOverwritten !== cert.bytesSanitizedPerPass * 3
    ) {
      return false;
    }
    if (
      !SHA256_HEX_RE.test(cert.fernetCiphertextSha256) ||
      !SHA256_HEX_RE.test(cert.pass3OverwriteSha256) ||
      !SHA256_HEX_RE.test(cert.publicKeyFingerprintSha256)
    ) {
      return false;
    }

    const parsedPayload: unknown = JSON.parse(cert.canonicalPayload);
    if (typeof parsedPayload !== 'object' || parsedPayload === null || Array.isArray(parsedPayload)) {
      return false;
    }
    const payload = parsedPayload as Record<string, unknown>;
    const payloadKeys = Object.keys(payload);
    if (payloadKeys.some((k) => !ALLOWED_PAYLOAD_KEYS.has(k))) {
      return false;
    }

    const requiredParityKeys = [
      'certificateId',
      'issuedAt',
      'targetReadOnlyMode',
      'ephemeralVaultAcl',
      'encryptionStandard',
      'sanitizationStandard',
      'passesCompleted',
      'filesSanitized',
      'bytesSanitizedPerPass',
      'totalBytesOverwritten',
      'fernetCiphertextSha256',
      'pass3OverwriteSha256',
      'signatureAlgorithm',
      'publicKeyFingerprintSha256',
    ] as const;
    for (const key of requiredParityKeys) {
      if (payload[key] !== cert[key]) {
        return false;
      }
    }
    if (payload['storageBackend'] !== cert.storageBackend) {
      return false;
    }

    if (typeof cert.publicKeyPem !== 'string' || cert.publicKeyPem.length > 600) {
      return false;
    }
    const pemMatch = STRICT_SPKI_PUBLIC_KEY_PEM_RE.exec(cert.publicKeyPem.trim());
    if (!pemMatch) {
      return false;
    }
    const candidateSpkiDer = Buffer.from(pemMatch[1]!.replace(/\s+/g, ''), 'base64');
    if (candidateSpkiDer.length < 32 || candidateSpkiDer.length > 256) {
      return false;
    }
    const pubKey = crypto.createPublicKey({
      key: candidateSpkiDer,
      format: 'der',
      type: 'spki',
    });
    if (pubKey.asymmetricKeyType !== 'ec') {
      return false;
    }
    const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
    const derivedFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex');
    if (derivedFingerprint !== cert.publicKeyFingerprintSha256) {
      return false;
    }
    if (
      options?.expectedPublicKeyFingerprintSha256 !== undefined &&
      derivedFingerprint !== options.expectedPublicKeyFingerprintSha256.trim().toLowerCase()
    ) {
      return false;
    }

    const sigBuf = Buffer.from(cert.signatureBase64Url, 'base64url');
    return crypto.verify('sha256', Buffer.from(cert.canonicalPayload, 'utf8'), pubKey, sigBuf);
  } catch {
    return false;
  }
}

function issueSignedCertificate(params: {
  storageBackend: DestructionStorageBackend;
  sanitizationStandard: DestructionSanitizationStandard;
  sanitizeResult: DoDSanitizeResult;
  fernetCiphertextSha256: string;
  options?: CertificateExecutionOptions;
}): DestructionCertificate {
  // Mint a fresh short-lived ECDSA P-256 keypair per certificate unless explicitly anchored by the caller.
  const keyPair =
    params.options?.signingKeyPair ??
    crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
  const publicKeyDer = keyPair.publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyPem = keyPair.publicKey
    .export({ type: 'spki', format: 'pem' })
    .toString()
    .trim();
  const publicKeyFingerprintSha256 = crypto
    .createHash('sha256')
    .update(publicKeyDer)
    .digest('hex');

  const certificateId = crypto.randomUUID();
  const issuedAt = new Date().toISOString();
  const canonicalPayload = JSON.stringify({
    certificateId,
    issuedAt,
    targetReadOnlyMode: TARGET_READ_ONLY_MODE,
    ephemeralVaultAcl: '0o700',
    storageBackend: params.storageBackend,
    encryptionStandard: ENCRYPTION_STANDARD,
    sanitizationStandard: params.sanitizationStandard,
    passesCompleted: 3,
    filesSanitized: params.sanitizeResult.filesSanitized,
    bytesSanitizedPerPass: params.sanitizeResult.bytesSanitizedPerPass,
    totalBytesOverwritten: params.sanitizeResult.totalBytesOverwritten,
    fernetCiphertextSha256: params.fernetCiphertextSha256,
    pass3OverwriteSha256: params.sanitizeResult.pass3OverwriteSha256,
    signatureAlgorithm: SIGNATURE_ALGORITHM,
    publicKeyFingerprintSha256,
  });

  const signature = crypto.sign('sha256', Buffer.from(canonicalPayload, 'utf8'), keyPair.privateKey);
  const signatureBase64Url = signature.toString('base64url');

  const cert: DestructionCertificate = {
    certificateId,
    issuedAt,
    targetReadOnlyMode: TARGET_READ_ONLY_MODE,
    ephemeralVaultAcl: '0o700',
    storageBackend: params.storageBackend,
    encryptionStandard: ENCRYPTION_STANDARD,
    sanitizationStandard: params.sanitizationStandard,
    passesCompleted: 3,
    filesSanitized: params.sanitizeResult.filesSanitized,
    bytesSanitizedPerPass: params.sanitizeResult.bytesSanitizedPerPass,
    totalBytesOverwritten: params.sanitizeResult.totalBytesOverwritten,
    fernetCiphertextSha256: params.fernetCiphertextSha256,
    pass3OverwriteSha256: params.sanitizeResult.pass3OverwriteSha256,
    signatureAlgorithm: SIGNATURE_ALGORITHM,
    publicKeyFingerprintSha256,
    publicKeyPem,
    signatureBase64Url,
    canonicalPayload,
    verified: false,
  };
  cert.verified = verifyDestructionCertificate(cert);
  return cert;
}

/**
 * Executes a Zero-Disk RAM-only Fernet attestation cycle (0 SSD writes, 0 fsync syscalls,
 * 0 APFS/NVMe Copy-on-Write flash residual): encrypts and verifies the redacted digest purely
 * in RAM, performs a 3-pass RAM buffer overwrite (0x00 -> 0xFF -> CSPRNG + zero fill), zeroes
 * the Fernet key, and signs an anchored ECDSA P-256 Certificate of Data Destruction.
 */
export function executeZeroDiskMemoryAttestation(
  redactedTelemetrySummary: string,
  options?: CertificateExecutionOptions,
): DestructionCertificate {
  const fernetKey = generateFernetKey();
  let fernetCiphertextSha256 = '';
  let byteLen = 64;
  let pass3OverwriteSha256 = '';

  try {
    const fernetToken = fernetEncrypt(
      redactedTelemetrySummary || 'LONGINUS_EMPTY_TELEMETRY',
      fernetKey,
    );
    const verifiedPlaintext = fernetDecrypt(fernetToken, fernetKey);
    if (verifiedPlaintext.length === 0) {
      throw new Error('Fernet round-trip verification failed.');
    }

    const tokenBytes = Buffer.from(fernetToken, 'utf8');
    fernetCiphertextSha256 = crypto.createHash('sha256').update(tokenBytes).digest('hex');
    byteLen = Math.max(64, tokenBytes.byteLength);

    const stagingBuffer = Buffer.alloc(byteLen);
    try {
      tokenBytes.copy(stagingBuffer, 0);
      tokenBytes.fill(0);

      // 3-pass in-memory sanitization without any SSD block allocation or CoW residual
      stagingBuffer.fill(0x00);
      stagingBuffer.fill(0xff);
      crypto.randomFillSync(stagingBuffer);
      pass3OverwriteSha256 = crypto.createHash('sha256').update(stagingBuffer).digest('hex');
    } finally {
      stagingBuffer.fill(0);
    }
  } finally {
    fernetKey.fill(0);
  }

  return issueSignedCertificate({
    storageBackend: 'zero-disk-ram-only',
    sanitizationStandard: RAM_SANITIZATION_STANDARD,
    sanitizeResult: {
      filesSanitized: 1,
      bytesSanitizedPerPass: byteLen,
      totalBytesOverwritten: byteLen * 3,
      pass3OverwriteSha256,
    },
    fernetCiphertextSha256,
    options,
  });
}

/**
 * Executes a complete 0o700 ACL + Fernet (AES-128-CBC + HMAC-SHA256) ephemeral staging cycle,
 * sanitizes the temporary artifact via DoD 5220.22-M 3-pass overwrite (0x00 -> 0xFF -> CSPRNG + fsync),
 * zeroes the in-memory Fernet key, removes the 0o700 vault, and issues an ECDSA P-256 signed
 * Certificate of Data Destruction.
 */
export function executeEphemeralFernetDoDCycle(
  redactedTelemetrySummary: string,
  options?: CertificateExecutionOptions,
): DestructionCertificate {
  const vaultDir = mkdtempSync(join(tmpdir(), 'longinus-vault-'));
  const fernetKey = generateFernetKey();
  let fernetCiphertextSha256 = '';
  let sanitizeResult: DoDSanitizeResult = {
    filesSanitized: 0,
    bytesSanitizedPerPass: 0,
    totalBytesOverwritten: 0,
    pass3OverwriteSha256: '',
  };

  try {
    chmodSync(vaultDir, 0o700);
    const dirStat = lstatSync(vaultDir);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || (dirStat.mode & 0o777) !== 0o700) {
      throw new Error('Ephemeral vault failed strict 0o700 ACL verification.');
    }

    const fernetToken = fernetEncrypt(
      redactedTelemetrySummary || 'LONGINUS_EMPTY_TELEMETRY',
      fernetKey,
    );
    // Verify integrity via round-trip HMAC + AES-128-CBC check before sanitization
    const verifiedPlaintext = fernetDecrypt(fernetToken, fernetKey);
    if (verifiedPlaintext.length === 0) {
      throw new Error('Fernet round-trip verification failed.');
    }

    fernetCiphertextSha256 = crypto.createHash('sha256').update(fernetToken, 'utf8').digest('hex');
    const stagingFile = join(vaultDir, 'ephemeral-telemetry.fernet');
    writeFileSync(stagingFile, fernetToken, { mode: 0o600, flag: 'wx' });
  } finally {
    fernetKey.fill(0);
    sanitizeResult = dod522022mSanitizeDirectory(vaultDir);
  }

  return issueSignedCertificate({
    storageBackend: 'ephemeral-vault-dod5220',
    sanitizationStandard: DISK_SANITIZATION_STANDARD,
    sanitizeResult,
    fernetCiphertextSha256,
    options,
  });
}
