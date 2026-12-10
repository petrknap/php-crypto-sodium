<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Box;

use PetrKnap\CryptoSodium\CryptoSodiumTrait;
use PetrKnap\CryptoSodium\DataEraser;
use PetrKnap\CryptoSodium\Exception;
use PetrKnap\CryptoSodium\KeyPairExtractor;
use PetrKnap\CryptoSodium\KeyPairGenerator;
use PetrKnap\HasRequirements\HasRequirements;
use SensitiveParameter;
use Throwable;

abstract class Base implements KeyPairGenerator, KeyPairExtractor, DataEraser
{
    use HasRequirements;
    use CryptoSodiumTrait;

    public function __construct()
    {
        self::checkRequirements(
            functions: [
                'sodium_crypto_box_keypair_from_secretkey_and_publickey',
                'sodium_crypto_box_seed_keypair',
                'sodium_crypto_box_keypair',
                'sodium_crypto_box_secretkey',
                'sodium_crypto_box_publickey',
            ],
        );
    }

    public function generateKeyPair(
        #[SensitiveParameter]
        string|null $seedOrSecretKey = null,
        string|null $publicKey = null,
    ): string {
        try {
            if ($seedOrSecretKey !== null && $publicKey !== null) {
                return sodium_crypto_box_keypair_from_secretkey_and_publickey($seedOrSecretKey, $publicKey);
            }
            if ($seedOrSecretKey !== null) {
                return sodium_crypto_box_seed_keypair($seedOrSecretKey);
            }
            return sodium_crypto_box_keypair();
        } catch (Throwable $reason) {
            throw new Exception\CouldNotGenerateKeyPair($reason);
        }
    }

    public function extractSecretKey(
        #[SensitiveParameter]
        string &$keyPair,
    ): string {
        try {
            return sodium_crypto_box_secretkey($keyPair);
        } catch (Throwable $reason) {
            throw new Exception\CouldNotExtractSecretKey($reason);
        }
    }

    public function extractPublicKey(
        #[SensitiveParameter]
        string &$keyPair,
    ): string {
        try {
            return sodium_crypto_box_publickey($keyPair);
        } catch (Throwable $reason) {
            throw new Exception\CouldNotExtractPublicKey($reason);
        }
    }
}
