FROM php:8.4-cli

# Fix libsodium
RUN set -eux \
 && SODIUM_VER="1.0.20" \
 && curl -fsSL "https://download.libsodium.org/libsodium/releases/libsodium-${SODIUM_VER}.tar.gz" -o /tmp/libsodium.tar.gz \
 && tar -xzf /tmp/libsodium.tar.gz -C /tmp \
 && cd "/tmp/libsodium-${SODIUM_VER}" \
 && ./configure --prefix=/usr/local \
 && make -j"$(nproc)" \
 && make install \
 && ldconfig \
 && rm -rf /tmp/libsodium* \
 && docker-php-ext-configure sodium --with-sodium=/usr/local \
 && docker-php-ext-install -j"$(nproc)" sodium \
;

# region included composer
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git \
      unzip \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
;
COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer
# endregion

# region included composer-library
WORKDIR /app
COPY . .
RUN composer update --prefer-lowest
# endregion
