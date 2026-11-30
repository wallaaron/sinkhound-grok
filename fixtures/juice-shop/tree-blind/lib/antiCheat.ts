/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import colors from './colors'
import path from 'path'
import fs from 'fs'
import { retrieveCodeSnippet } from '../routes/vulnCodeSnippet'
import { readFixes } from '../routes/vulnCodeFixes'
import { type Challenge } from '../data/types'
import { getCodeChallenges } from './codingChallenges'
import logger from './logger'
import { type NextFunction, type Request, type Response } from 'express'
import * as utils from './utils'
import { type ChallengeKey } from '@juice-shop/models/challenge'

const tightlyCoupledChallenges = {
  ch_18e1ad: ['ch_2b8ecc'],
  ch_b5bea0: ['ch_e0a37d', 'ch_4381e9', 'ch_a9e1c7', 'ch_fea001'],
  ch_5c3c7f: ['ch_f8f346', 'ch_df8cf8', 'ch_9ac29e', 'ch_78277f'],
  ch_f19f7f: ['ch_f8f346', 'ch_df8cf8', 'ch_9ac29e', 'ch_78277f'],
  ch_f8f346: ['ch_df8cf8', 'ch_9ac29e', 'ch_78277f']
}

const looselyCoupledChallenges = [
  ['ch_e0a37d', 'ch_4381e9', 'ch_a9e1c7', 'ch_fea001'],
  ['ch_f19f7f', 'ch_f8f346'],
  ['ch_57a824', 'ch_2d2ac7'],
  ['ch_894eef', 'ch_507496'],
  ['misplacedIacFiles', 'ch_1b92c1', 'ch_781990']
]

const trivialChallenges = ['ch_34c2f8', 'ch_6f2f5a', 'ch_98c64c']

const solves: Array<{ challenge: any, phase: string, timestamp: Date, cheatScore: number }> = [{ challenge: {}, phase: 'server start', timestamp: new Date(), cheatScore: 0 }] // seed with server start timestamp

const preSolveInteractions: Array<{ challengeKey: ChallengeKey, urlFragments: string[], interactions: boolean[] }> = [
  { challengeKey: 'ch_e0cb8a', urlFragments: ['/assets/public/images/uploads/%E1%93%9A%E1%98%8F%E1%97%A2-'], interactions: [false] },
  { challengeKey: 'ch_2ac884', urlFragments: ['/ftp'], interactions: [false] },
  { challengeKey: 'ch_e0a37d', urlFragments: ['/ftp', '/ftp/eastere.gg'], interactions: [false, false] },
  { challengeKey: 'ch_8c4252', urlFragments: ['/ftp', '/gur/qrif/ner/fb/shaal/gurl/uvq/na/rnfgre/rtt/jvguva/gur/rnfgre/rtt'], interactions: [false, false] },
  { challengeKey: 'ch_4381e9', urlFragments: ['/ftp', '/ftp/package.json.bak'], interactions: [false, false] },
  { challengeKey: 'ch_a9e1c7', urlFragments: ['/ftp', '/ftp/coupons_2013.md.bak'], interactions: [false, false] },
  { challengeKey: 'ch_959bb7', urlFragments: ['/ftp', '/ftp/incident-support.kdbx'], interactions: [false, false] },
  { challengeKey: 'ch_fea001', urlFragments: ['/ftp', '/ftp/suspicious_errors.yml'], interactions: [false, false] },
  { challengeKey: 'misplacedIacFiles', urlFragments: ['/infrastructure'], interactions: [false] },
  { challengeKey: 'ch_42d1b4', urlFragments: ['/api-docs', '/b2b/v2/orders'], interactions: [false, false] },
  { challengeKey: 'ch_d0d186', urlFragments: ['/api-docs', '/b2b/v2/orders'], interactions: [false, false] }
]

const challengeSourceFiles: Record<string, string[]> = {
  ch_6e62d1: ['ftp/package.json.bak'],
  ch_a772e4: ['ftp/package.json.bak'],
  ch_155eb7: ['ftp/package.json.bak'],
  ch_f2f6a1: ['ftp/package.json.bak'],
  ch_781990: ['infrastructure/docker-compose.yml']
}

export const checkForPreSolveInteractions = () => ({ url }: Request, res: Response, next: NextFunction) => {
  const normalizedPath = url.split('?')[0].toLowerCase()
  preSolveInteractions.forEach((preSolveInteraction) => {
    for (let i = 0; i < preSolveInteraction.urlFragments.length; i++) {
      const fragment = preSolveInteraction.urlFragments[i].toLowerCase()
      if (normalizedPath.endsWith(fragment) || normalizedPath.endsWith(`${fragment}/`)) {
        preSolveInteraction.interactions[i] = true
      }
    }
  })
  next()
}

export const calculateCheatScore = (challenge: Challenge, isCheating = false) => {
  if (isCheating) {
    logger.info(`Cheat score for ${colors.cyan(challenge.key)} solved by using a bypass, direct access, etc. cheat: ${colors.red('1')}`)
    solves.push({ challenge, phase: 'hack it', timestamp: new Date(), cheatScore: 1 })
    return 1
  } else {
    const timestamp = new Date()
    let cheatScore = 0
    let timeFactor = 2
    timeFactor *= (config.get('challenges.showHints') ? 1 : 1.5)
    timeFactor *= (challenge.tutorialOrder && config.get('hackingInstructor.isEnabled') ? 0.5 : 1)
    if (areTightlyCoupled(challenge, previous().challenge) || isLooselyCoupledToPreviouslySolved(challenge) || isTrivial(challenge)) {
      timeFactor = 0
    }

    const minutesExpectedToSolve = challenge.difficulty * timeFactor
    const minutesSincePreviousSolve = (timestamp.getTime() - previous().timestamp.getTime()) / 60000
    if (minutesExpectedToSolve > 0) {
      cheatScore += Math.max(0, 1 - (minutesSincePreviousSolve / minutesExpectedToSolve))
    }

    const preSolveInteraction = preSolveInteractions.find((preSolveInteraction) => preSolveInteraction.challengeKey === challenge.key)
    let percentPrecedingInteraction = -1
    if (preSolveInteraction) {
      percentPrecedingInteraction = preSolveInteraction.interactions.filter(Boolean).length / (preSolveInteraction.interactions.length)
      const multiplierForMissingExpectedInteraction = 1 + Math.max(0, 1 - percentPrecedingInteraction) / 2
      cheatScore *= multiplierForMissingExpectedInteraction
    }

    cheatScore = Math.min(1, cheatScore)

    logger.info(`Cheat score for ${areTightlyCoupled(challenge, previous().challenge) ? 'tightly coupled ' : (isLooselyCoupledToPreviouslySolved(challenge) ? 'loosely coupled ' : (isTrivial(challenge) ? 'trivial ' : ''))}${challenge.tutorialOrder ? 'tutorial ' : ''}${colors.cyan(challenge.key)} solved in ${Math.round(minutesSincePreviousSolve)}min (expected ~${minutesExpectedToSolve}min) with${config.get('challenges.showHints') ? '' : 'out'} hints allowed${percentPrecedingInteraction > -1 ? (' and ' + percentPrecedingInteraction * 100 + '% expected preceding URL interaction') : ''}: ${cheatScore < 0.33 ? colors.green(cheatScore.toString()) : (cheatScore < 0.66 ? colors.yellow(cheatScore.toString()) : colors.red(cheatScore.toString()))}`)
    solves.push({ challenge, phase: 'hack it', timestamp, cheatScore })
    return cheatScore
  }
}

export const calculateFindItCheatScore = async (challenge: Challenge) => {
  const timestamp = new Date()
  let timeFactor = 0.001
  timeFactor *= (challenge.key === 'ch_3a4b1a' && config.get('hackingInstructor.isEnabled') ? 0.5 : 1)
  let cheatScore = 0

  const codeSnippet = await retrieveCodeSnippet(challenge.key)
  if (codeSnippet == null) {
    return 0
  }
  const { snippet, vulnLines } = codeSnippet
  timeFactor *= vulnLines.length
  const identicalSolved = await ch_1e53d6(challenge)
  if (identicalSolved) {
    timeFactor = 0.8 * timeFactor
  }
  const minutesExpectedToSolve = Math.ceil(snippet.length * timeFactor)
  const minutesSincePreviousSolve = (timestamp.getTime() - previous().timestamp.getTime()) / 60000
  cheatScore += Math.max(0, 1 - (minutesSincePreviousSolve / minutesExpectedToSolve))

  logger.info(`Cheat score for "Find it" phase of ${challenge.key === 'ch_3a4b1a' && config.get('hackingInstructor.isEnabled') ? 'tutorial ' : ''}${colors.cyan(challenge.key)} solved in ${Math.round(minutesSincePreviousSolve)}min (expected ~${minutesExpectedToSolve}min): ${cheatScore < 0.33 ? colors.green(cheatScore.toString()) : (cheatScore < 0.66 ? colors.yellow(cheatScore.toString()) : colors.red(cheatScore.toString()))}`)
  solves.push({ challenge, phase: 'find it', timestamp, cheatScore })

  return cheatScore
}

export const calculateFixItCheatScore = async (challenge: Challenge) => {
  const timestamp = new Date()
  let cheatScore = 0

  const { fixes } = readFixes(challenge.key)
  const minutesExpectedToSolve = Math.floor(fixes.length / 2)
  const minutesSincePreviousSolve = (timestamp.getTime() - previous().timestamp.getTime()) / 60000
  cheatScore += Math.max(0, 1 - (minutesSincePreviousSolve / minutesExpectedToSolve))

  logger.info(`Cheat score for "Fix it" phase of ${colors.cyan(challenge.key)} solved in ${Math.round(minutesSincePreviousSolve)}min (expected ~${minutesExpectedToSolve}min): ${cheatScore < 0.33 ? colors.green(cheatScore.toString()) : (cheatScore < 0.66 ? colors.yellow(cheatScore.toString()) : colors.red(cheatScore.toString()))}`)
  solves.push({ challenge, phase: 'fix it', timestamp, cheatScore })
  return cheatScore
}

const median = (values: number[]) => {
  const sorted = [...values].sort((a, b) => a - b)
  const middle = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle]
}

export const totalCheatScore = () => {
  return solves.length > 1 ? median(solves.map(({ cheatScore }) => cheatScore)) : 0
}

function areTightlyCoupled (challenge: Challenge, ch_625301: Challenge) {
  // @ts-expect-error FIXME any type issues
  return tightlyCoupledChallenges[challenge.key]?.indexOf(ch_625301.key) > -1 || tightlyCoupledChallenges[ch_625301.key]?.indexOf(challenge.key) > -1
}

function isLooselyCoupledToPreviouslySolved (challenge: Challenge) {
  for (const group of looselyCoupledChallenges) {
    if (group.includes(challenge.key)) {
      for (const solve of solves) {
        if (group.includes(solve.challenge.key) && solve.challenge.key !== challenge.key) {
          return true
        }
      }
    }
  }
  return false
}

function isTrivial (challenge: Challenge) {
  return trivialChallenges.includes(challenge.key)
}

function previous () {
  return solves[solves.length - 1]
}

export const reset = () => {
  solves.length = 0
  solves.push({ challenge: {}, phase: 'server start', timestamp: new Date(), cheatScore: 0 })
  preSolveInteractions.forEach((preSolveInteraction) => {
    preSolveInteraction.interactions.fill(false)
  })
}

const sourceFileCache = new Map<string, string>()

function loadSourceFile (relativePath: string): string {
  if (sourceFileCache.has(relativePath)) {
    return sourceFileCache.get(relativePath)!
  }
  try {
    const content = fs.readFileSync(path.resolve(relativePath), 'utf8')
    sourceFileCache.set(relativePath, content)
    return content
  } catch {
    return ''
  }
}

export function checkForSourceFileOverlap (challengeKey: string, submission: string): boolean {
  const sourceFiles = challengeSourceFiles[challengeKey]
  if (!sourceFiles || submission.length < 100) {
    return false
  }

  for (const filePath of sourceFiles) {
    const fileContent = loadSourceFile(filePath)
    if (fileContent.length === 0) continue

    const overlapScore = utils.diceCoefficient(submission.toLowerCase().trim(), fileContent.toLowerCase().trim())

    if (overlapScore >= 0.75) {
      logger.warn(`Detected source file overlap for ${colors.cyan(challengeKey)}: ${Math.round(overlapScore * 100)}% similarity with ${filePath}`)
      return true
    }
  }
  return false
}

export const ch_1e53d6 = async (challenge: Challenge): Promise<boolean> => {
  const codingChallenges = await getCodeChallenges()
  if (!codingChallenges.has(challenge.key)) {
    return false
  }

  const codingChallengesToCompareTo = codingChallenges.get(challenge.key)
  if (!codingChallengesToCompareTo?.snippet) {
    return false
  }
  const snippetToCompareTo = codingChallengesToCompareTo.snippet

  for (const [challengeKey, { snippet }] of codingChallenges.entries()) {
    if (challengeKey === challenge.key) {
      // don't compare to itself
      continue
    }

    if (snippet === snippetToCompareTo) {
      for (const solvedChallenges of solves) {
        if (solvedChallenges.phase === 'find it') {
          return true
        }
      }
    }
  }
  return false
}
