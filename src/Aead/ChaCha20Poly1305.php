<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\HasRequirements\HasRequirements;

/* final */class ChaCha20Poly1305 extends Base
{
    use HasRequirements;

    /**
     * @deprecated
     *
     * @todo remove it
     */
    public const HEADER_BYTES = SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_NPUBBYTES;

    public function __construct()
    {
        self::checkRequirements(
            functions: [
                'sodium_crypto_aead_chacha20poly1305_keygen',
                'sodium_crypto_aead_chacha20poly1305_encrypt',
                'sodium_crypto_aead_chacha20poly1305_decrypt',
            ],
            constants: [
                'SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_NPUBBYTES',
            ],
        );

        parent::__construct(
            keygen: 'sodium_crypto_aead_chacha20poly1305_keygen',
            encrypt: 'sodium_crypto_aead_chacha20poly1305_encrypt',
            decrypt: 'sodium_crypto_aead_chacha20poly1305_decrypt',
            nonceBytes: constant('SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_NPUBBYTES'),
        );
    }
}
