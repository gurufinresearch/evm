

./build/evmd tx bank send cosmos1gzsvk8rruqn2sx64acfsskrwy8hvrmafzhvvr0 cosmos1cml96vmptgw99syqrrz8az79xer2pcgp95srxm 10atest --keyring-backend test --gas-prices 3000000atest


./build/evmd q bank balances cosmos1gzsvk8rruqn2sx64acfsskrwy8hvrmafzhvvr0 --keyring-backend test


./build/evmd tx wauth transfer \
    --from-addr cosmos1gzsvk8rruqn2sx64acfsskrwy8hvrmafzhvvr0 \
    --to cosmos1egrkr5tu8azafsl6pyt3dgeft4nsuekjkq7trh \
    --coins 1000000atest \
    --nonce 4902d3f68db95b8d4acf238ec36835198834dcf5cdc68d8863254a8e1bebdc1f \
    --valid-before 2026-04-01T04:37:00Z \
    --auth-chain-id 9001 \
    --signature 23fc02d2fde30eedf1b64649244e7d3f0985aabf04db794cfe15b36c041c44e8072c93fc60f46a2c48709b3baa0af5c2b9612c436d99c8993db1bf5e2f871d2a \
    --from cosmos1fx944mzagwdhx0wz7k9tfztc8g3lkfk6pzezqh \
    --keyring-backend test --gas-prices 300000atest



./build/evmd tx wauth receive \
    --from-addr cosmos1gzsvk8rruqn2sx64acfsskrwy8hvrmafzhvvr0 \
    --to cosmos1egrkr5tu8azafsl6pyt3dgeft4nsuekjkq7trh \
    --coins 1000000atest \
    --nonce 8e3f5b6bfd3891fb1bb7fc0e018c216925a6683a8e0afee04f9a709c8ee2ad97 \
    --valid-before 2026-04-01T04:51:19Z \
    --auth-chain-id 9001 \
    --signature 410c2e3b084661b3b32cc3695dd2bbae99c45357c4f047143fb2355acc16a46312350502a20077689dcc211ae35ac5c54437c4171bd69c3d04120e5f7588a8c9 \
    --from cosmos1egrkr5tu8azafsl6pyt3dgeft4nsuekjkq7trh \
    --keyring-backend test --gas-prices 300000atest



./build/evmd tx wauth cancel \
    --nonce 8e3f5b6bfd3891fb1bb7fc0e018c216925a6683a8e0afee04f9a709c8ee2ad97 \
    --from cosmos1gzsvk8rruqn2sx64acfsskrwy8hvrmafzhvvr0 \
    --keyring-backend test --gas-prices 300000atest