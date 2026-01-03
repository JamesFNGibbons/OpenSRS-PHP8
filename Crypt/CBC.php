<?php

/**
 * Crypt_CBC compatibility stub for OpenSRS library.
 *
 * This is a minimal implementation to replace the PEAR Crypt_CBC package
 * which is not available via Composer. It uses OpenSSL instead of the
 * deprecated mcrypt extension.
 *
 * The OpenSRS library expects this class to be available at Crypt/CBC.php
 * relative to the opensrs-php directory.
 */
class Crypt_CBC
{
    private $key;
    private $cipher;
    private $iv;

    /**
     * Constructor.
     *
     * @param string $key The encryption key
     * @param string $cipher The cipher type ('DES', 'BLOWFISH', or 'SSL')
     */
    public function __construct($key, $cipher = 'BLOWFISH')
    {
        $this->key = $key;
        $this->cipher = strtoupper($cipher);
    }

    /**
     * Encrypt data.
     *
     * @param string $data Data to encrypt
     * @return string Encrypted data
     */
    public function encrypt($data)
    {
        if ($this->cipher === 'SSL') {
            // SSL encryption is handled at the socket level in OpenSRS
            return $data;
        }

        // Map cipher names to OpenSSL methods
        $method = match ($this->cipher) {
            'DES' => 'des-cbc',
            'BLOWFISH' => 'bf-cbc',
            default => 'bf-cbc',
        };

        // Generate IV
        $ivLength = openssl_cipher_iv_length($method);
        if ($ivLength === false) {
            throw new \RuntimeException("Invalid cipher method: {$method}");
        }

        $this->iv = openssl_random_pseudo_bytes($ivLength);
        $encrypted = openssl_encrypt($data, $method, $this->key, OPENSSL_RAW_DATA, $this->iv);

        if ($encrypted === false) {
            throw new \RuntimeException('Encryption failed');
        }

        // Return IV + encrypted data (OpenSRS expects this format)
        return $this->iv . $encrypted;
    }

    /**
     * Decrypt data.
     *
     * @param string $data Data to decrypt
     * @return string Decrypted data
     */
    public function decrypt($data)
    {
        if ($this->cipher === 'SSL') {
            // SSL decryption is handled at the socket level in OpenSRS
            return $data;
        }

        // Map cipher names to OpenSSL methods
        $method = match ($this->cipher) {
            'DES' => 'des-cbc',
            'BLOWFISH' => 'bf-cbc',
            default => 'bf-cbc',
        };

        // Extract IV from data
        $ivLength = openssl_cipher_iv_length($method);
        if ($ivLength === false || strlen($data) < $ivLength) {
            throw new \RuntimeException("Invalid data or cipher method: {$method}");
        }

        $iv = substr($data, 0, $ivLength);
        $encrypted = substr($data, $ivLength);

        $decrypted = openssl_decrypt($encrypted, $method, $this->key, OPENSSL_RAW_DATA, $iv);

        if ($decrypted === false) {
            throw new \RuntimeException('Decryption failed');
        }

        return $decrypted;
    }

    /**
     * Destructor for compatibility with PEAR Crypt_CBC.
     */
    public function _Crypt_CBC()
    {
        // Cleanup if needed
    }
}

