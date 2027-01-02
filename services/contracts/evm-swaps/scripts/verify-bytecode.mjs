// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

// Verifies deterministic compilation of ../CreditAtomicSwap.sol with pinned solc 0.8.38
// (evmVersion: cancun, optimizer enabled, runs: 200), asserts zero compiler warnings/errors,
// asserts EIP-170 size compliance, and checks exact SHA-256 digests of creation & deployed
// runtime bytecode across LF-normalized source.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import solc from 'solc';

const EXPECTED_SOLC_PREFIX = '0.8.38+';
const EXPECTED_CREATION_SHA256 = '5a5c688c145007937f0796be490229ec1a8ed04d38fc44d3524171cae4c4fd30';
const EXPECTED_DEPLOYED_SHA256 = '5cbd6f12a33cddcf021c0f1e0cba9ba63851b6fffe29723bea0f84d59a010826';
const EIP170_MAX_BYTES = 24_576;

const contractPath = fileURLToPath(new URL('../CreditAtomicSwap.sol', import.meta.url));
const normalizedSource = readFileSync(contractPath, 'utf8').replace(/\r\n/g, '\n');

const compileOnce = () => {
  const input = {
    language: 'Solidity',
    sources: {
      'CreditAtomicSwap.sol': { content: normalizedSource },
    },
    settings: {
      evmVersion: 'cancun',
      optimizer: { enabled: true, runs: 200 },
      outputSelection: {
        '*': {
          '*': ['evm.bytecode.object', 'evm.deployedBytecode.object'],
        },
      },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const diagnostics = (out.errors || []).map((e) => e.formattedMessage);
  assert.deepEqual(diagnostics, [], 'solc emitted errors or warnings');
  return out.contracts['CreditAtomicSwap.sol'].CreditAtomicSwap.evm;
};

const sha256Hex = (hexStr) => createHash('sha256').update(Buffer.from(hexStr, 'hex')).digest('hex');

const version = solc.version();
assert.ok(version.startsWith(EXPECTED_SOLC_PREFIX), `unexpected solc version: ${version}`);

const first = compileOnce();
const second = compileOnce();

assert.equal(first.bytecode.object, second.bytecode.object, 'non-deterministic creation bytecode');
assert.equal(
  first.deployedBytecode.object,
  second.deployedBytecode.object,
  'non-deterministic deployed runtime bytecode',
);

const creationBytes = first.bytecode.object.length / 2;
const deployedBytes = first.deployedBytecode.object.length / 2;
assert.ok(creationBytes > 0 && deployedBytes > 0, 'empty bytecode');
assert.ok(deployedBytes <= EIP170_MAX_BYTES, `deployed bytecode exceeds EIP-170: ${deployedBytes}`);

const creationSha256 = sha256Hex(first.bytecode.object);
const deployedSha256 = sha256Hex(first.deployedBytecode.object);

assert.equal(
  creationSha256,
  EXPECTED_CREATION_SHA256,
  `creation bytecode SHA-256 mismatch (got ${creationSha256})`,
);
assert.equal(
  deployedSha256,
  EXPECTED_DEPLOYED_SHA256,
  `deployed runtime bytecode SHA-256 mismatch (got ${deployedSha256})`,
);

console.log(
  JSON.stringify(
    {
      solc: version,
      evmVersion: 'cancun',
      optimizerRuns: 200,
      creationBytes,
      creationSha256,
      deployedBytes,
      deployedSha256,
      deterministic: true,
    },
    null,
    2,
  ),
);
