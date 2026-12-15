<?php

declare(strict_types = 1);

namespace App\Middleware;

use Dotenv\Dotenv;

use App\Middleware\HeaderValidateMiddleware;

class HeaderValidateFactory
{
    public function __invoke($container): HeaderValidateMiddleware
    {
        (Dotenv::createImmutable(__DIR__ . '/../../../..'))->load();

        return new HeaderValidateMiddleware($container->get('DbAdapter'));
    }
}
