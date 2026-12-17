<?php

declare(strict_types=1);

namespace App\Handler;

use \DateInterval;
use \DateTime;
use \Exception;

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

final class DecryptHandler implements RequestHandlerInterface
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
        $availableAlgos = ['sodium', 'zupt'];

        $requestedAlgo = $request->getHeader('caas-qualifier');
        $requestedAlgo = $requestedAlgo[0];

        if (!in_array($requestedAlgo, $availableAlgos)) {
            $log->info('Invalid decryption algo.');
            return new EmptyResponse(400, [
                'caas-offending-headers' => 'caas-qualifier',
                'caas-reason' => 'Hashing algo ' . $requestedAlgo . ' does not exist.',
            ]);
        }

        $body = json_decode($request->getBody()->getContents());

        if ($requestedAlgo === 'zupt') {
            $zupt = new \Zupt\Zupt();

            $publicKey = base64_decode($body->caas_crypto_key);
            $privateKey = base64_decode($body->caas_crypto_private_key);
            $header = base64_decode( $body->caas_crypto_header);
            $data = base64_decode($body->encrypted_data);

            $result = $zupt->decrypt($privateKey, $data, $header);

            $log->info('Executed decryption with libzupt.');
        } else if ($requestedAlgo === 'sodium') {
            $nonce = base64_decode($body->caas_crypto_nonce);
            $key = base64_decode($body->caas_crypto_key);
            $data = base64_decode($body->encrypted_data);

            $result = sodium_crypto_secretbox_open($data, $nonce, $key);

            $log->info('Executed decryption with sodium.');
        }

        return new TextResponse($result, 200, [
            'Content-Type' => 'text/plain',
        ]);
    }
}
