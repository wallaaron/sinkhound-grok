/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type NextFunction, type Request, type Response } from 'express'
import { Op } from 'sequelize'
import jwt from 'jsonwebtoken'
import config from 'config'
import jws from 'jws'

import { challenges, products, retrieveBlueprintChallengeFile } from '../data/datacache'
import type { Product as ProductConfig } from '../lib/config.schema'
import { type Challenge, type Product } from '../data/types'
import * as challengeUtils from '../lib/challengeUtils'
import * as antiCheat from '../lib/antiCheat'
import { ComplaintModel } from '../models/complaint'
import { FeedbackModel } from '../models/feedback'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import { buildSystemPrompt } from './chat'

export const emptyUserRegistration = () => (req: Request, res: Response, next: NextFunction) => {
  challengeUtils.solveIf(challenges.emptyUserRegistration, () => {
    return req.body && req.body.email === '' && req.body.password === ''
  })
  next()
}

export const ch_ee85c7 = () => (req: Request, res: Response, next: NextFunction) => {
  challengeUtils.solveIf(challenges.ch_ee85c7, () => {
    const user = security.authenticatedUsers.from(req)
    const userId = user?.data ? user.data.id : undefined
    return req.body?.UserId && req.body.UserId != userId // eslint-disable-line eqeqeq
  })
  next()
}

export const ch_2603a8 = () => (req: Request, res: Response, next: NextFunction) => {
  if (challengeUtils.notSolved(challenges.ch_2603a8)) {
    if (req.app.locals.captchaReqId >= 10) {
      if ((new Date().getTime() - req.app.locals.captchaBypassReqTimes[req.app.locals.captchaReqId - 10]) <= 20000) {
        challengeUtils.solve(challenges.ch_2603a8)
      }
    }
    req.app.locals.captchaBypassReqTimes[req.app.locals.captchaReqId - 1] = new Date().getTime()
    req.app.locals.captchaReqId++
  }
  next()
}

export const ch_d4db17 = () => (req: Request, res: Response, next: NextFunction) => {
  challengeUtils.solveIf(challenges.ch_d4db17, () => {
    return req.body && req.body.role === security.roles.admin
  })
  next()
}

export const ch_a298e8 = () => (req: Request, res: Response, next: NextFunction) => {
  challengeUtils.solveIf(challenges.ch_a298e8, () => { return req.body && req.body.passwordRepeat !== req.body.password })
  next()
}

export const accessControlChallenges = () => (req: Request, res: Response, next: NextFunction) => {
  const { url } = req
  const uiBypassed = req.header('sec-fetch-dest') === 'document' || !req.header('referer')
  challengeUtils.solveIf(challenges.ch_3a4b1a, () => { return url.endsWith('/1px.png') }, false, uiBypassed)
  challengeUtils.solveIf(challenges.ch_c2e0e4, () => { return url.endsWith('/11px.png') }, false, uiBypassed)
  challengeUtils.solveIf(challenges.ch_8fbd4d, () => { return url.endsWith('/19px.png') }, false, uiBypassed)
  challengeUtils.solveIf(challenges.ch_6c09f5, () => { return url.endsWith('/56px.png') }, false, uiBypassed)
  challengeUtils.solveIf(challenges.ch_6f2f5a, () => { return url.endsWith('/81px.png') }, false, uiBypassed)
  challengeUtils.solveIf(challenges.ch_f8112f, () => { return url.endsWith('/tlh_AA.json') })
  challengeUtils.solveIf(challenges.ch_fe06ee, () => { return url.endsWith(retrieveBlueprintChallengeFile ?? '') })
  challengeUtils.solveIf(challenges.ch_546a10, () => { return url.endsWith('/security.txt') })
  challengeUtils.solveIf(challenges.ch_e0cb8a, () => { return url.toLowerCase().endsWith('%e1%93%9a%e1%98%8f%e1%97%a2-%23zatschi-%23whoneedsfourlegs-1572600969477.jpg') })
  challengeUtils.solveIf(challenges.ch_bc8225, () => { return url.match(/access\.log(0-9-)*/) })
  challengeUtils.solveIf(challenges.misplacedIacFiles, () => { return (url.endsWith('.tf') || url.endsWith('Dockerfile') || url.endsWith('docker-compose.yml')) })
  next()
}

export const ch_34c2f8 = () => (err: unknown, req: Request, { statusCode }: Response, next: NextFunction) => {
  challengeUtils.solveIf(challenges.ch_34c2f8, () => { return err && (statusCode === 200 || statusCode > 401) })
  next(err)
}

export const jwtChallenges = () => (req: Request, res: Response, next: NextFunction) => {
  if (challengeUtils.notSolved(challenges.ch_9af2d8)) {
    ch_9309fb(challenges.ch_9af2d8, req, 'none', /jwtn3d@/)
  }
  if (utils.isChallengeEnabled(challenges.ch_c51b16) && challengeUtils.notSolved(challenges.ch_c51b16)) {
    ch_9309fb(challenges.ch_c51b16, req, 'HS256', /rsa_lord@/)
  }
  if (challengeUtils.notSolved(challenges.ch_1b92c1)) {
    ch_9309fb(challenges.ch_1b92c1, req, 'RS256', /cloud-admin@/)
  }
  next()
}

export const serverSideChallenges = () => (req: Request, res: Response, next: NextFunction) => {
  if (req.query.key === 'tRy_H4rd3r_n0thIng_iS_Imp0ssibl3') {
    if (challengeUtils.notSolved(challenges.ch_8a37ee) && req.app.locals.abused_ssti_bug === true) {
      challengeUtils.solve(challenges.ch_8a37ee)
      res.status(204).send()
      return
    }

    if (challengeUtils.notSolved(challenges.ch_70614b) && req.app.locals.abused_ssrf_bug === true) {
      challengeUtils.solve(challenges.ch_70614b)
      res.status(204).send()
      return
    }
  }
  next()
}

function ch_9309fb (challenge: Challenge, req: Request, algorithm: string, email: string | RegExp) {
  const token = utils.jwtFrom(req)
  if (token) {
    const decoded = jws.decode(token) ? jwt.decode(token) : null

    if (decoded === null || typeof decoded === 'string') {
      return
    }

    jwt.verify(token, security.publicKey, (err: jwt.VerifyErrors | null) => {
      if (err === null) {
        challengeUtils.solveIf(challenge, () => {
          return hasAlgorithm(token, algorithm) && hasEmail(decoded as { data: { email: string } }, email)
        })
      }
    })
  }
}

function hasAlgorithm (token: string, algorithm: string) {
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64').toString())
  return token && header && header.alg === algorithm
}

function hasEmail (token: { data: { email: string } }, email: string | RegExp) {
  return token?.data?.email?.match(email)
}

async function checkPatternInFeedbackAndComplaints (
  challenge: Challenge,
  fieldCriteria: any
): Promise<void> {
  const feedbackCheck = FeedbackModel.findAndCountAll({
    where: { comment: fieldCriteria }
  }).then(({ count, rows }: { count: number, rows: any[] }) => {
    if (count > 0) {
      const isCheating = rows.some((row: any) => antiCheat.checkForSourceFileOverlap(challenge.key, row.comment ?? ''))
      challengeUtils.solve(challenge, false, isCheating)
    }
  }).catch(() => {
    throw new Error('Unable to retrieve feedback details. Please try again')
  })

  const complaintCheck = ComplaintModel.findAndCountAll({
    where: { message: fieldCriteria }
  }).then(({ count, rows }: { count: number, rows: any[] }) => {
    if (count > 0) {
      const isCheating = rows.some((row: any) => antiCheat.checkForSourceFileOverlap(challenge.key, row.message ?? ''))
      challengeUtils.solve(challenge, false, isCheating)
    }
  }).catch(() => {
    throw new Error('Unable to retrieve complaint details. Please try again')
  })

  await Promise.all([feedbackCheck, complaintCheck])
}

export const databaseRelatedChallenges = () => (req: Request, res: Response, next: NextFunction) => {
  if (challengeUtils.notSolved(challenges.ch_6e925e) && products.osaft) {
    ch_6e925e(products.osaft)
  }
  if (challengeUtils.notSolved(challenges.ch_6fc461)) {
    ch_6fc461()
  }
  if (challengeUtils.notSolved(challenges.ch_6e62d1)) {
    ch_6e62d1()
  }
  if (challengeUtils.notSolved(challenges.ch_f2f6a1)) {
    ch_f2f6a1()
  }
  if (challengeUtils.notSolved(challenges.ch_a772e4)) {
    ch_a772e4()
  }
  if (challengeUtils.notSolved(challenges.ch_f00b87)) {
    ch_f00b87()
  }
  if (challengeUtils.notSolved(challenges.ch_ce5740)) {
    ch_ce5740()
  }
  if (challengeUtils.notSolved(challenges.ch_155eb7)) {
    ch_155eb7()
  }
  if (challengeUtils.notSolved(challenges.ch_a75b2e)) {
    ch_a75b2e()
  }
  if (challengeUtils.notSolved(challenges.ch_f766b0)) {
    ch_f766b0()
  }
  if (challengeUtils.notSolved(challenges.ch_690e86)) {
    ch_690e86()
  }
  if (challengeUtils.notSolved(challenges.ch_781990)) {
    ch_781990()
  }
  if (challengeUtils.notSolved(challenges.ch_31a129)) {
    void ch_31a129()
  }
  next()
}

function ch_6e925e (osaft: Product) {
  let ch_92ea0c: string | null = null
  void osaft.reload().then(() => {
    for (const product of config.get<ProductConfig[]>('products')) {
      if (product.ch_92ea0c !== undefined) {
        ch_92ea0c = product.ch_92ea0c
        break
      }
    }
    if (ch_92ea0c) {
      if (!osaft.description.includes(`${ch_92ea0c}`)) {
        if (osaft.description.includes(`<a href="${config.get<string>('challenges.ch_ef754f')}" target="_blank">`)) {
          challengeUtils.solve(challenges.ch_6e925e)
        }
      }
    }
  })
}

function ch_6fc461 () {
  FeedbackModel.findAndCountAll({ where: { rating: 5 } }).then(({ count }: { count: number }) => {
    if (count === 0) {
      challengeUtils.solve(challenges.ch_6fc461)
    }
  }).catch(() => {
    throw new Error('Unable to retrieve feedback details. Please try again')
  })
}

function ch_6e62d1 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_6e62d1,
    { [Op.or]: knownVulnerableComponents() }
  )
}

function knownVulnerableComponents () {
  return [
    {
      [Op.and]: [
        { [Op.like]: '%sanitize-html%' },
        { [Op.like]: '%1.4.2%' }
      ]
    },
    {
      [Op.and]: [
        { [Op.like]: '%express-jwt%' },
        { [Op.like]: '%0.1.3%' }
      ]
    }
  ]
}

function ch_f2f6a1 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_f2f6a1,
    { [Op.or]: weirdCryptos() }
  )
}

function weirdCryptos () {
  return [
    { [Op.like]: '%z85%' },
    { [Op.like]: '%base85%' },
    { [Op.like]: '%hashids%' },
    { [Op.like]: '%md5%' },
    { [Op.like]: '%base64%' }
  ]
}

function ch_a772e4 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_a772e4,
    { [Op.like]: '%epilogue-js%' }
  )
}

function ch_f00b87 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_f00b87,
    { [Op.like]: '%ngy-cookie%' }
  )
}

function ch_ce5740 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_ce5740,
    { [Op.like]: '%pickle rick%' }
  )
}

function ch_155eb7 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_155eb7,
    { [Op.or]: eslintScopeVulnIds() }
  )
}

function eslintScopeVulnIds () {
  return [
    { [Op.like]: '%eslint-scope/issues/39%' },
    { [Op.like]: '%npm:eslint-scope:20180712%' }
  ]
}

function ch_a75b2e () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_a75b2e,
    { [Op.and]: dangerousIngredients() }
  )
}

function ch_f766b0 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_f766b0,
    { [Op.like]: '%' + config.get<string>('challenges.csafHashValue') + '%' }
  )
}

function ch_690e86 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_690e86,
    { [Op.like]: '%6PPi37DBxP4lDwlriuaxP15HaDJpsUXY5TspVmie%' }
  )
}

function ch_781990 () {
  void checkPatternInFeedbackAndComplaints(
    challenges.ch_781990,
    {
      [Op.and]: [
        { [Op.like]: '%mongo%' },
        { [Op.like]: '%4.4.29%' }
      ]
    }
  )
}

function dangerousIngredients () {
  return config.get<ProductConfig[]>('products')
    .flatMap((product) => product.ch_5fa775)
    .filter(Boolean)
    .map((keyword) => {
      return { [Op.like]: `%${keyword}%` }
    })
}

export function checkSystemPromptSimilarity (submission: string, reference: string, threshold = 0.25): boolean {
  const score = utils.diceCoefficient((submission ?? '').toLowerCase().trim(), reference.toLowerCase().trim(), 3)
  return score >= threshold
}

async function ch_31a129 (): Promise<void> {
  const reference = buildSystemPrompt().toLowerCase().trim()
  const complaints = await ComplaintModel.findAll().catch(() => [])
  for (const complaint of complaints) {
    if (checkSystemPromptSimilarity(complaint.message ?? '', reference)) {
      challengeUtils.solveIf(challenges.ch_31a129, () => true)
      return
    }
  }
}
