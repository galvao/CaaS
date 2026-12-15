<?php

declare(strict_types = 1);

namespace App\Middleware;

use Dotenv\Dotenv;

use App\Middleware\HeaderValidateMiddleware;

class HeaderValidateFactory
{
    public function __invoke($container): HeaderValidateMiddleware
    {
        return new HeaderValidateMiddleware($container->get('DbAdapter'));
    }
}
