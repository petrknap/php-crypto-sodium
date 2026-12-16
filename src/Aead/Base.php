<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\CryptoSodium\CiphertextWithNonce;
use PetrKnap\CryptoSodium\CryptoSodiumTrait;
use PetrKnap\CryptoSodium\DataEraser;
use PetrKnap\CryptoSodium\Exception;
use PetrKnap\CryptoSodium\KeyGenerator;
use PetrKnap\Optional\Optional;
use SensitiveParameter;

abstract class Base implements KeyGenerator, DataEraser
{
    use CryptoSodiumTrait;

    /**
     * @param callable-string $keygen
     * @param callable-string $encrypt
     * @param callable-string $decrypt
     * @param int<0, max> $nonceBytes
     */
    public function __construct(
        private readonly string $keygen,
        private readonly string $encrypt,
        private readonly string $decrypt,
        private readonly int $nonceBytes,
    ) {
    }

    public function generateKey(): string
    {
        return ($this->keygen)();
    }

    /**
     * @throws Exception\CouldNotEncryptData
     */
    public function encrypt(
        string $message,
        #[SensitiveParameter]
        string &$key,
        string|null $nonce = null,
        string|null $additionalData = null,
    ): CiphertextWithNonce {
        return $this->wrapEncryption(function (string $message, string $nonce) use (&$key, $additionalData): string {
            return ($this->encrypt)(
                $message,
                $additionalData ?? '',
                $nonce,
                $key,
            );
        }, $message, $nonce, $this->nonceBytes);
    }

    /**
     * @throws Exception\CouldNotDecryptData
     */
    public function decrypt(
        CiphertextWithNonce|string $ciphertext,
        #[SensitiveParameter]
        string &$key,
        string|null $nonce = null,
        string|null $additionalData = null,
    ): string {
        return $this->wrapDecryption(function (string $ciphertext, string $nonce) use (&$key, $additionalData): string {
            return Optional::ofFalsable(($this->decrypt)(
                $ciphertext,
                $additionalData ?? '',
                $nonce,
                $key,
            ))->orElseThrow(function () use ($ciphertext) {
                return new Exception\CouldNotDecryptData($this->decrypt, $ciphertext);
            });
        }, $ciphertext, $nonce, $this->nonceBytes);
    }
}
