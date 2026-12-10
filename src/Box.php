<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium;

use PetrKnap\HasRequirements\HasRequirements;
use PetrKnap\Optional\Optional;
use SensitiveParameter;

/* final */class Box extends Box\Base
{
    use HasRequirements;
    use CryptoSodiumTrait;

    /**
     * @deprecated
     *
     * @todo remove it
     */
    public const HEADER_BYTES = SODIUM_CRYPTO_BOX_NONCEBYTES;

    public function __construct()
    {
        parent::__construct();
        self::checkRequirements(
            functions: [
                'sodium_crypto_box',
                'sodium_crypto_box_open',
            ],
            constants: [
                'SODIUM_CRYPTO_BOX_NONCEBYTES',
            ],
        );
    }

    /**
     * @param non-empty-string $encryptionKeyPair senders private key and recipients public key
     *
     * @throws Exception\CouldNotEncryptData
     */
    public function encrypt(
        string $message,
        #[SensitiveParameter]
        string &$encryptionKeyPair,
        string|null $nonce = null,
    ): CiphertextWithNonce {
        return $this->wrapEncryption(static function (string $message, string $nonce) use (&$encryptionKeyPair): string {
            return sodium_crypto_box($message, $nonce, $encryptionKeyPair);
        }, $message, $nonce, SODIUM_CRYPTO_BOX_NONCEBYTES);
    }

    /**
     * @param non-empty-string $decryptionKeyPair recipients private key and senders public key
     *
     * @throws Exception\CouldNotDecryptData
     */
    public function decrypt(
        CiphertextWithNonce|string $ciphertext,
        #[SensitiveParameter]
        string &$decryptionKeyPair,
        string|null $nonce = null,
    ): string {
        return $this->wrapDecryption(static function (string $ciphertext, string $nonce) use (&$decryptionKeyPair): string {
            return Optional::ofFalsable(
                sodium_crypto_box_open($ciphertext, $nonce, $decryptionKeyPair),
            )->orElseThrow(
                static fn () => new Exception\CouldNotDecryptData('sodium_crypto_box_open', $ciphertext),
            );
        }, $ciphertext, $nonce, SODIUM_CRYPTO_BOX_NONCEBYTES);
    }
}
