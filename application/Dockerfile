FROM php:8.5-fpm

USER root

RUN apt -y update
RUN apt -y install apache2 cmake curl gcc sudo vim libnss-wrapper git iputils-ping libffi-dev libicu-dev libonig5 libonig-dev libsodium23 libsodium-dev libxml2-dev libcurl4-openssl-dev libeditreadline-dev libzip5 libzip-dev make nodejs npm sqitch libdbd-pg-perl postgresql-client postgresql pgcli libpq-dev
RUN docker-php-ext-install bcmath curl exif ffi fileinfo intl mbstring pcntl pdo pdo_pgsql pgsql sodium zip

RUN service apache2 stop
RUN mkdir -p /var/www/html/CaaS
WORKDIR /var/www/html/CaaS

# Replaces Apache's default DocumentRoot for the project's so there's no need for vhosts
RUN sed -i 's/\/var\/www\/html/\/var\/www\/html\/CaaS\/public/g' /etc/apache2/sites-available/000-default.conf

RUN a2enmod rewrite

RUN php -r "copy('https://getcomposer.org/installer', 'composer-setup.php');"
RUN php composer-setup.php
RUN php -r "unlink('composer-setup.php');"
RUN mv composer.phar /usr/local/bin/composer

RUN service apache2 start

