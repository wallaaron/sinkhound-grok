/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'

export const CHALLENGE_KEYS = [
  'ch_9d558e',
  'ch_bc8225',
  'ch_d4db17',
  'ch_8fbd4d',
  'ch_894eef',
  'ch_513157',
  'ch_6c09f5',
  'ch_24d94b',
  'ch_6fdabb',
  'ch_de811f',
  'ch_c2e0e4',
  'ch_42d1b4',
  'ch_2603a8',
  'ch_edde2f',
  'ch_8fbc3a',
  'ch_f1a99c',
  'ch_5b5bb0',
  'ch_2ac884',
  'ch_57a824',
  'ch_b92bd5',
  'ch_5c3c7f',
  'ch_e0a37d',
  'ch_4c6d83',
  'emptyUserRegistration',
  'ch_1231a7',
  'ch_34c2f8',
  'ch_eed90d',
  'ch_f8112f',
  'ch_6fc461',
  'ch_1fe6f4',
  'ch_ee85c7',
  'ch_8cb52d',
  'ch_c51b16',
  'ch_4381e9',
  'ch_a9e1c7',
  'ch_f00b87',
  'ch_43a177',
  'ch_ebd6c5',
  'ch_c79892',
  'ch_db185d',
  'ch_90283a',
  'ch_a75b2e',
  'ch_a772e4',
  'ch_18e1ad',
  'ch_871954',
  'ch_878221',
  'ch_5b6917',
  'ch_9ce635',
  'ch_1d5296',
  'ch_959bb7',
  'ch_5aa65a',
  'ch_fea001',
  'ch_518a71',
  'ch_8c4252',
  'ch_c7512c',
  'ch_42e171',
  'ch_bdd06a',
  'ch_7cd326',
  'ch_2b8ecc',
  'ch_93a692',
  'ch_795130',
  'ch_6f2f5a',
  'ch_7d2b66',
  'ch_6e925e',
  'ch_865ef7',
  'ch_a298e8',
  'ch_f246c5',
  'ch_5e0ad7',
  'ch_320ce1',
  'ch_1e9ec1',
  'ch_fe06ee',
  'ch_70614b',
  'ch_8a37ee',
  'ch_3a4b1a',
  'ch_546a10',
  'ch_012b04',
  'ch_ce5740',
  'ch_d0d186',
  'ch_155eb7',
  'ch_275515',
  'ch_9af2d8',
  'ch_f19f7f',
  'ch_f8f346',
  'ch_9c16f0',
  'ch_507496',
  'ch_d21087',
  'ch_6e62d1',
  'ch_f2f6a1',
  'ch_1dc577',
  'ch_df8cf8',
  'ch_9ac29e',
  'ch_78277f',
  'ch_431b45',
  'ch_e0cb8a',
  'ch_9adecc',
  'ch_b0b436',
  'misplacedIacFiles',
  'ch_87e24d',
  'ch_735fc5',
  'ch_2d2ac7',
  'ch_95d7dc',
  'ch_a27562',
  'ch_e80c3a',
  'ch_b5bea0',
  'ch_41d45a',
  'ch_98c64c',
  'ch_f766b0',
  'ch_3f0a52',
  'ch_690e86',
  'ch_d41f0b',
  'ch_731cc7',
  'ch_7a26fb',
  'ch_0b395e',
  'ch_31a129',
  'ch_1b92c1',
  'ch_781990',
  'ch_fd5ffa',
  'ch_e715ab'
] as const

export type ChallengeKey = typeof CHALLENGE_KEYS[number]

class Challenge extends Model<
InferAttributes<Challenge>,
InferCreationAttributes<Challenge>
> {
  declare id: CreationOptional<number>
  declare name: string
  declare category: string
  declare description: string
  declare difficulty: number
  declare mitigationUrl: CreationOptional<string> | null
  declare key: ChallengeKey
  declare disabledEnv: CreationOptional<string> | null
  declare tutorialOrder: CreationOptional<number> | null
  declare tags: string | undefined
  declare solved: CreationOptional<boolean>
  declare codingChallengeStatus: CreationOptional<number>
  declare ch_88b531: boolean
}

const ChallengeModelInit = (sequelize: Sequelize) => {
  Challenge.init(
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      key: {
        type: DataTypes.ENUM,
        values: CHALLENGE_KEYS
      },
      name: DataTypes.STRING,
      category: DataTypes.STRING,
      tags: DataTypes.STRING,
      description: DataTypes.STRING,
      difficulty: DataTypes.INTEGER,
      mitigationUrl: DataTypes.STRING,
      solved: DataTypes.BOOLEAN,
      disabledEnv: DataTypes.STRING,
      tutorialOrder: DataTypes.NUMBER,
      codingChallengeStatus: DataTypes.NUMBER,
      ch_88b531: DataTypes.BOOLEAN
    },
    {
      tableName: 'Challenges',
      sequelize
    }
  )
}

export { Challenge as ChallengeModel, ChallengeModelInit }
