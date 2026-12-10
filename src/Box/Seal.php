<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Box;

use PetrKnap\CryptoSodium\CiphertextWithNonce;
use PetrKnap\CryptoSodium\CryptoSodiumTrait;
use PetrKnap\CryptoSodium\Exception;
use PetrKnap\HasRequirements\HasRequirements;
use PetrKnap\Optional\Optional;
use SensitiveParameter;

/* final */class Seal extends Base
{
    use HasRequirements;
    use CryptoSodiumTrait;

    public function __construct()
    {
        parent::__construct();
        self::checkRequirements(
            functions: [
                'sodium_crypto_box_seal',
                'sodium_crypto_box_seal_open',
            ],
        );
    }

    /**
     * @param non-empty-string $publicKey recipients public key
     *
     * @throws Exception\CouldNotEncryptData
     */
    public function encrypt(
        string $message,
        #[SensitiveParameter]
        string &$publicKey,
    ): CiphertextWithNonce {
        return $this->wrapEncryption(
            static fn (string $message): string => sodium_crypto_box_seal($message, $publicKey),
            $message,
            nonce: null,
            nonceBytes: 0,
        );
    }

    /**
     * @param non-empty-string $keyPair recipients private key and recipients public key
     * @param ''|null $nonce always empty; `sodium_crypto_box_seal` stores it in the ciphertext
     *
     * @throws Exception\CouldNotDecryptData
     */
    public function decrypt(
        CiphertextWithNonce|string $ciphertext,
        #[SensitiveParameter]
        string &$keyPair,
        string|null $nonce = null,
    ): string {
        return $this->wrapDecryption(
            static fn (string $ciphertext): string => Optional::ofFalsable(
                sodium_crypto_box_seal_open($ciphertext, $keyPair),
            )->orElseThrow(
                static fn () => new Exception\CouldNotDecryptData('sodium_crypto_box_seal_open', $ciphertext),
            ),
            $ciphertext,
            nonce: $nonce,
            nonceBytes: 0,
        );
    }
}
