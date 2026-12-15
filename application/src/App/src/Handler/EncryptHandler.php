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
    Service\DataGateway,
    Model\Access,
    Model\Token,
};

final class EncryptHandler implements RequestHandlerInterface
{
    const DTF = 'Y-m-d H:i:s O';

    public function __construct(
        private readonly string $containerName,
        private readonly RouterInterface $router,
        private readonly Adapter $dbAdapter
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $availableAlgos = ['sodium'];

        if (extension_loaded('FFI')) {
            $availableAlgos[] = 'zupt';
        }

        $requestedAlgo = $request->getHeader('caas-qualifier');
        $requestedAlgo = $requestedAlgo[0];

        if (!in_array($requestedAlgo, $availableAlgos)) {
            return new EmptyResponse(400, [
                'caas-offending-headers' => 'caas-qualifier',
                'caas-reason' => 'Hashing algo ' . $requestedAlgo . ' does not exist.',
            ]);
        }

        $body = $request->getBody()->getContents();

        $responseHeaders = ['Content-Type' => 'application/json'];

        if ($requestedAlgo === 'sodium') {
            $nonce = random_bytes(24);
            $key = sodium_crypto_secretbox_keygen();
            $result = [
                'caas_crypto_key' => '',
                'caas_crypto_nonce' => '',
                'encrypted_data' => '',
            ];

            $result['caas_crypto_nonce'] = base64_encode($nonce);
            $result['caas_crypto_key'] = base64_encode($key);
            $result['encrypted_data'] = base64_encode(
                sodium_crypto_secretbox(
                    $body,
                    $nonce,
                    $key,
                )
            );
        } else if ($requestedAlgo === 'zupt') {
            $zupt = new \Zupt\Zupt();
            $keyPair = $zupt->generateKeyPair();
            $data = $zupt->encrypt($keyPair['publicKey'], $body);

            $result = [
                'caas_crypto_key' => base64_encode($keyPair['publicKey']),
                'caas_crypto_private_key' => base64_encode($keyPair['secretKey']),
                'caas_crypto_header' => base64_encode($data['encHeader']),
                'encrypted_data' => base64_encode($data['ciphertext']),
            ];
        }

        return new TextResponse(json_encode($result), 200, $responseHeaders);
    }
}
