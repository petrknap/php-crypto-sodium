<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\CryptoSodium\CiphertextWithNonce;
use PetrKnap\CryptoSodium\CryptoSodiumTestCase;

final class Aegis128LTest extends CryptoSodiumTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->instance = new Aegis128L();
        $key = base64_decode('agHFE00tM21OJOnRbUPTwg==');
        $additionalData = 'AD';
        $ciphertextWithNonce = new CiphertextWithNonce(
            ciphertext: base64_decode('CIf3bs9aXppszVnYIxcd8Xk/FqEJIF8GHi9GtQkZyg5wFgHJQBbnIhlEfKDY'),
            nonce: base64_decode('witQWSX8B7EpSyCD0TZzBQ=='),
        );
        $this->encryptArgsSet = [
            [self::MESSAGE, $key, $ciphertextWithNonce->nonce, $additionalData],
        ];
        $this->encrypted = $ciphertextWithNonce->toBinary();

        $this->decryptArgsSet = [
            [$this->encrypted, $key, null, $additionalData],
            [$ciphertextWithNonce, $key, null, $additionalData],
            [$ciphertextWithNonce->ciphertext, $key, $ciphertextWithNonce->nonce, $additionalData],
        ];
    }
}
