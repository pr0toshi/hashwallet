import hardhatEthers from "@nomicfoundation/hardhat-ethers";
import hardhatEthersChaiMatchers from "@nomicfoundation/hardhat-ethers-chai-matchers";
import hardhatKeystore from "@nomicfoundation/hardhat-keystore";
import hardhatMocha from "@nomicfoundation/hardhat-mocha";
import hardhatNetworkHelpers from "@nomicfoundation/hardhat-network-helpers";
import hardhatVerify from "@nomicfoundation/hardhat-verify";
import { configVariable, defineConfig } from "hardhat/config";

// One compiler, one set of settings, for tests and deployments alike: the bytecode the tests
// run is the bytecode that ships.
//
// - The version is pinned. Change it together with the pragma in contracts/HashChainWallet.sol.
// - "paris" keeps PUSH0, MCOPY and transient storage out of the bytecode, so the wallet deploys
//   on networks that are behind Ethereum's latest hard fork.
// - The IR pipeline at 200 runs gave the smallest wallet and the cheapest calls of the settings
//   measured: about 1.02M gas to deploy against 1.38M to 1.69M without it.
const compiler = {
  version: "0.8.38",
  settings: {
    evmVersion: "paris",
    viaIR: true,
    optimizer: { enabled: true, runs: 200 },
  },
};

export default defineConfig({
  plugins: [
    hardhatEthers,
    hardhatEthersChaiMatchers,
    hardhatKeystore,
    hardhatMocha,
    hardhatNetworkHelpers,
    hardhatVerify,
  ],
  solidity: {
    profiles: {
      default: compiler,
      production: compiler,
    },
  },
  paths: {
    tests: {
      mocha: "test/e2e",
      solidity: "test/solidity",
    },
  },
  test: {
    solidity: {
      // `default` is what `npm test` and CI run. `deep` is the long run before a release:
      //   npm run test:deep
      // A handler call that reverts is a bug in the test, not a result, in either profile.
      profiles: {
        default: {
          fuzz: { runs: 2_000 },
          invariant: { runs: 64, depth: 128, failOnRevert: true },
        },
        deep: {
          fuzz: { runs: 200_000 },
          invariant: { runs: 512, depth: 256, failOnRevert: true },
        },
      },
    },
    mocha: {
      timeout: 120_000,
    },
  },
  networks: {
    // The network a wallet is deployed to: any EVM chain, named by its RPC URL. Both values are
    // read from the environment, or from the encrypted store of `npx hardhat keystore set`.
    target: {
      type: "http",
      chainType: "generic",
      url: configVariable("HASHWALLET_RPC_URL"),
      accounts: [configVariable("HASHWALLET_DEPLOYER_KEY")],
    },
  },
  verify: {
    etherscan: { apiKey: configVariable("ETHERSCAN_API_KEY") },
  },
});
