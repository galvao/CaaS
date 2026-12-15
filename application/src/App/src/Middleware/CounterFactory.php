<?php

declare(strict_types = 1);

namespace App\Middleware;

use Dotenv\Dotenv;

use App\Middleware\CounterMiddleware;

class CounterFactory
{
    public function __invoke($container): CounterMiddleware
    {
        (Dotenv::createImmutable(__DIR__ . '/../../../..'))->load();

        return new CounterMiddleware($container->get('DbAdapter'));
    }
}
