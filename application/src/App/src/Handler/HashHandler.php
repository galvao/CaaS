<?php

declare(strict_types=1);

namespace App\Handler;

use \DateInterval;
use \DateTime;
use \Exception;

use LaminasDbCompanion\DataGateway;

use Laminas\{
    Db\Adapter\Adapter,
    Diactoros\Response\EmptyResponse,
    Diactoros\Response\JsonResponse,
    Diactoros\Response\TextResponse,
    ServiceManager\ServiceManager,
};
use Mezzio\Router\{
    LaminasRouter,
    RouterInterface,
};
use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\RequestHandlerInterface,
};

use Symfony\Component\Uid\Uuid;

use App\{
    Service\LogService as Log,
};

final class HashHandler implements RequestHandlerInterface
{
    public function __construct(
        private readonly string $containerName,
        private readonly RouterInterface $router,
        private readonly Adapter $dbAdapter
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $log = Log::getLog();

        $requestedAlgo = $request->getHeader('caas-qualifier');
        $requestedAlgo = $requestedAlgo[0];

        $availableAlgos = array_merge(array_values(hash_algos()), array_values(password_algos()));

        if (!in_array($requestedAlgo, $availableAlgos)) {
            $log->info('Invalid hashing algo.');
            return new EmptyResponse(400, [
                'caas-offending-headers' => 'caas-qualifier',
                'caas-reason' => 'Hashing algo ' . $requestedAlgo . ' does not exist.',
            ]);
        }

        $body = json_decode($request->getBody()->getContents());

        if (substr($requestedAlgo, 0, 6) === 'argon2') {
            $requestedAlgo = constant('PASSWORD_' . strtoupper($requestedAlgo));
            $result = password_hash($body->raw_data, $requestedAlgo);
        } else {
            $result = hash($requestedAlgo, $body->raw_data);
        }

        $log->info('Executed hashing with ' . $requestedAlgo .  '.');
        return new TextResponse($result, 200, ['Content-Type' => 'text/plain']);
    }
}
