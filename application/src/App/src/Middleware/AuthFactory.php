<?php

declare(strict_types = 1);

namespace App\Middleware;

use Dotenv\Dotenv;

use App\Middleware\AuthMiddleware;

class AuthFactory
{
    public function __invoke($container): AuthMiddleware
    {
        return new AuthMiddleware($container->get('DbAdapter'));
    }
}
