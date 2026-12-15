<?php
declare(strict_types = 1);

namespace App\Middleware;

use \Exception;

use Dotenv\Dotenv;

use Laminas\Diactoros\Response\EmptyResponse;

use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\MiddlewareInterface,
    Server\RequestHandlerInterface,
};

class EnvLoaderMiddleware implements MiddlewareInterface
{
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $path = __DIR__ . '/../../../..';

        try {
            $env = Dotenv::createImmutable($path);
            $env->load();
        } catch (Exception $e) {
            return new EmptyResponse(500, ['caas-reason' => $e->getMessage()]);
        }

        return $handler->handle($request);
    }
}

