<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\HasRequirements\Exception\MissingRequirement;
use PetrKnap\HasRequirements\HasRequirements;

/* final */class Aes256Gcm extends Base
{
    use HasRequirements;

    /**
     * @deprecated
     *
     * @todo remove it
     */
    public const HEADER_BYTES = SODIUM_CRYPTO_AEAD_AES256GCM_NPUBBYTES;

    public function __construct()
    {
        self::checkRequirements(
            functions: [
                'sodium_crypto_aead_aes256gcm_is_available',
                'sodium_crypto_aead_aes256gcm_keygen',
                'sodium_crypto_aead_aes256gcm_encrypt',
                'sodium_crypto_aead_aes256gcm_decrypt',
            ],
            constants: [
                'SODIUM_CRYPTO_AEAD_AES256GCM_NPUBBYTES',
            ],
        );

        if (!sodium_crypto_aead_aes256gcm_is_available()) {
            throw new MissingRequirement(self::class, 'available', 'aes256gcm');
        }

        parent::__construct(
            keygen: 'sodium_crypto_aead_aes256gcm_keygen',
            encrypt: 'sodium_crypto_aead_aes256gcm_encrypt',
            decrypt: 'sodium_crypto_aead_aes256gcm_decrypt',
            nonceBytes: constant('SODIUM_CRYPTO_AEAD_AES256GCM_NPUBBYTES'),
        );
    }
}
